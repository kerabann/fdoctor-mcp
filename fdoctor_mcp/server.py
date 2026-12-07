"""MCP-сервер fdoctor-mcp (Streamable HTTP).

Пользователь подключается со своими заголовками:
    X-Fdoctor-Card-Number: TEST-CARD
    X-Fdoctor-Password:    ...

Сервер сам логинится этим номером карты, кэширует access_token на volume
и переиспользует его до первой ошибки «токен истёк» (error_code 1/2),
после чего один раз перелогинивается.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import html
import math
import re
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import date as _date, datetime, timedelta, timezone
from functools import cache
import logging
import os
import time
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.mcpserver import Context, Image, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from .api import BASE_URL, DOC_VIEW_PATHS, ApiError, FdoctorClient
from .store import Store

log = logging.getLogger("fdoctor_mcp")

CARD_HEADER = "x-fdoctor-card-number"
PASSWORD_HEADER = "x-fdoctor-password"

api = FdoctorClient(os.getenv("FD_API_BASE", BASE_URL))


@cache
def header_store() -> Store:
    return Store(os.getenv("FDATA_DIR", "/data"))


@dataclass
class ClinicSession:
    token: str
    patient_id: str | int
    device: str
    expires_at: int


clinic_session: ContextVar[ClinicSession | None] = ContextVar("clinic_session", default=None)


@dataclass(frozen=True)
class ClinicTool:
    fn: Callable[..., Any]
    description: str
    writes: bool


clinic_tools: dict[str, ClinicTool] = {}

_locks: dict[str, asyncio.Lock] = {}

mcp = MCPServer(
    "fdoctor",
    version="0.1.0",
    instructions=(
        "Доступ к личному кабинету «Семейный доктор». "
        "Учётные данные передаются клиентом в заголовках X-Fdoctor-Card-Number "
        "и X-Fdoctor-Password. Инструменты: get_user_info — профиль пациента, "
        "list_directions — направления с разбивкой на «записан / не записан / запись не требуется»."
    ),
)


def clinic_tool(*, name: str, description: str, writes: bool = False):
    def register(fn: Callable[..., Any]) -> Callable[..., Any]:
        mcp.add_tool(fn, name=name, description=description)
        clinic_tools[name] = ClinicTool(fn, description, writes)
        return fn

    return register


def _lock(card: str) -> asyncio.Lock:
    lock = _locks.get(card)
    if lock is None:
        lock = _locks[card] = asyncio.Lock()
    return lock


def _creds(headers: Any) -> tuple[str, str]:
    """Достаёт card_number/password из заголовков (или Basic auth, или env)."""
    h = {str(k).lower(): v for k, v in dict(headers or {}).items()}

    card = h.get(CARD_HEADER)
    password = h.get(PASSWORD_HEADER)

    if not (card and password):
        auth = h.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                raw = base64.b64decode(auth.split(None, 1)[1]).decode()
                card_b, _, password_b = raw.partition(":")
                card = card or card_b
                password = password or password_b
            except (binascii.Error, UnicodeDecodeError, IndexError):
                pass

    card = card or os.getenv("FD_CARD_NUMBER")
    password = password or os.getenv("FD_PASSWORD")

    if not card or not password:
        raise ToolError(
            "Нужны учётные данные: передайте заголовки "
            "X-Fdoctor-Card-Number и X-Fdoctor-Password при подключении к MCP."
        )
    return card.strip(), password


def _max_age() -> int:
    """Необязательный проактивный refresh, секунды (0 — выключено)."""
    try:
        return int(os.getenv("FD_TOKEN_MAX_AGE", "0"))
    except ValueError:
        return 0


def _too_old(rec: dict[str, Any]) -> bool:
    age = _max_age()
    if age <= 0:
        return False
    issued = rec.get("issued_at")
    if not isinstance(issued, (int, float)):
        return False
    return (time.time() - issued) > age


async def _authorized(
    ctx: Context,
    call: Callable[[str, Any, str], Awaitable[Any]],
    *,
    action: str,
) -> Any:
    """Гарантирует валидный токен и выполняет call(token, pid, device).

    Кэш переиспользуется, пока API не скажет «токен истёк»; тогда — один перелогин.
    """
    session = clinic_session.get()
    if session is not None:
        if session.expires_at <= time.time():
            raise ToolError("Сессия кабинета истекла. Подключите карту заново.")
        try:
            return await call(session.token, session.patient_id, session.device)
        except ApiError as exc:
            if exc.is_token_error:
                session.expires_at = 0
                raise ToolError("Сессия кабинета истекла. Подключите карту заново.") from None
            raise ToolError("Кабинет клиники отклонил запрос.") from None

    card, password = _creds(ctx.headers)
    store = header_store()
    async with _lock(card):
        record = store.token(card)
        device = store.device_id(card)

        if record and not _too_old(record) and store.password_ok(card, password):
            try:
                result = await call(record["access_token"], record.get("pid"), device)
                log.info("%s: pid=%s (cached token)", action, record.get("pid"))
                return result
            except ApiError as exc:
                if not exc.is_token_error:
                    log.warning("%s: pid=%s, API error %s", action, record.get("pid"), exc.code)
                    raise ToolError(f"Не удалось выполнить запрос: {exc}") from exc
                log.info("%s: pid=%s, token rejected (%s), re-login", action, record.get("pid"), exc.code)
                store.clear_token(card)

        try:
            login = await api.login(card, password, device)
        except ApiError as exc:
            log.warning("login failed for card ***%s: %s", card[-4:], exc.code)
            raise ToolError(f"Не удалось войти: {exc}") from exc

        user = login["user"]
        store.save_token(card, login["access_token"], user.get("pid"), password)
        log.info("%s: pid=%s (fresh login)", action, user.get("pid"))
        return await call(login["access_token"], user.get("pid"), device)


@clinic_tool(
    name="get_user_info",
    description=(
        "Возвращает информацию о пользователе из личного кабинета «Семейный доктор»: "
        "pid (номер карты), ФИО, телефон, e-mail, баланс, программу, привилегии и т.д."
    ),
)
async def get_user_info(ctx: Context) -> dict[str, Any]:
    data = await _authorized(ctx, lambda token, pid, device: api.profile(token, pid, device),
                             action="profile")
    return data["user"]


def _slim(item: dict[str, Any]) -> dict[str, Any]:
    """Убирает медиа-шум (иконки/аватары), оставляя смысловые поля."""
    out = {k: v for k, v in item.items() if k != "icon"}
    spec = out.get("specialty")
    if isinstance(spec, dict):
        out["specialty"] = {k: spec.get(k) for k in ("id", "title") if k in spec}
    specs = out.get("specialtys")
    if isinstance(specs, list):
        out["specialtys"] = [
            {k: x.get(k) for k in ("id", "title") if k in x} if isinstance(x, dict) else x
            for x in specs
        ]
    return out


# Статусы направлений (GET directions/):
#   record != null   -> уже записан (record: date/description/visit_id)
#   planned == true  -> ещё не записан, можно записаться («Записаться»)
#   planned == false -> запись не требуется (planned_title «Запись не требуется»)
def _direction_status(item: dict[str, Any]) -> str:
    if item.get("record"):
        return "booked"
    if item.get("planned") is True:
        return "not_booked"
    return "no_booking_required"


@clinic_tool(
    name="list_directions",
    description=(
        "Возвращает направления (referrals) из личного кабинета «Семейный доктор», "
        "разложенные по статусам: booked — уже есть запись, not_booked — запись ещё нужна, "
        "no_booking_required — запись не требуется. В ответе counts и три списка с полями "
        "направления (id, title, group, specialty, date, expire_day, sender, text, price, "
        "record (дата/описание записи), planned_title). "
        "Необязательный specs — фильтр по специальностям, как ?specs= в приложении."
    ),
)
async def list_directions(ctx: Context, specs: str | None = None) -> dict[str, Any]:
    items = await _authorized(
        ctx,
        lambda token, pid, device: api.directions(token, pid, device, specs=specs),
        action="directions",
    )

    buckets: dict[str, list[dict[str, Any]]] = {
        "booked": [],
        "not_booked": [],
        "no_booking_required": [],
    }
    for item in items:
        status = _direction_status(item)
        buckets[status].append({**_slim(item), "status": status})

    return {
        "counts": {
            "total": len(items),
            "booked": len(buckets["booked"]),
            "not_booked": len(buckets["not_booked"]),
            "no_booking_required": len(buckets["no_booking_required"]),
        },
        **buckets,
    }



# --------------------------------------------------------------- анализы

_ANALYSIS_FIELDS = (
    "id", "visit_id", "name", "group", "sub_title", "dt", "dt_visit",
    "status", "status_name", "params_count", "marker", "payed", "broken",
    "exec_comment", "filename", "pdf", "can_send_to_email", "explorer",
    "doctor_short", "specialty",
)


def _drop_none(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


def _reference(item: dict[str, Any]) -> str | None:
    lo, hi, unit = item.get("minval"), item.get("maxval"), item.get("unit") or ""
    if lo is None and hi is None:
        return None
    if lo is not None and hi is not None:
        text = f"{lo}–{hi}"
    elif lo is not None:
        text = f"≥ {lo}"
    else:
        text = f"≤ {hi}"
    return f"{text} {unit}".strip()


def _slim_analysis(item: dict[str, Any]) -> dict[str, Any]:
    return _drop_none({k: item.get(k) for k in _ANALYSIS_FIELDS})


def _slim_param(item: dict[str, Any]) -> dict[str, Any]:
    out = {k: item.get(k) for k in (
        "id", "param_id", "name", "unit", "result", "number_result",
        "minval", "maxval", "status", "result_comment", "comment", "location",
    )}
    ref = _reference(item)
    if ref:
        out["reference"] = ref
    return _drop_none(out)


def _slim_point(item: dict[str, Any]) -> dict[str, Any]:
    out = {k: item.get(k) for k in (
        "dt", "result", "number_result", "minval", "maxval", "status",
    )}
    ref = _reference(item)
    if ref:
        out["reference"] = ref
    return _drop_none(out)


def _slim_groups(groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for group in groups or []:
        items = [_slim_param(i) for i in group.get("items") or []]
        out.append(_drop_none({
            "title": group.get("title"),
            "comment": group.get("comment"),
            "items": items,
        }))
    return out


@clinic_tool(
    name="list_analyses",
    description=(
        "Список результатов анализов из медкарты «Семейного доктора»: название, группа, "
        "дата, статус (good/bad/none), число показателей, наличие PDF-файла и ссылка на него. "
        "Фильтры: months (YYYY-MM), search, limit/offset. Возвращает count (всего по фильтру), "
        "items и доступные months."
    ),
)
async def list_analyses(
    ctx: Context,
    months: str | None = None,
    search: str | None = None,
    limit: int = 20,
    offset: int = 0,
    include_months: bool = True,
) -> dict[str, Any]:
    data = await _authorized(
        ctx,
        lambda token, pid, device: api.analyses(
            token, pid, device, months=months, search=search, limit=limit, offset=offset
        ),
        action="analyses",
    )
    result: dict[str, Any] = {
        "count": data.get("count", len(data.get("results") or [])),
        "items": [_slim_analysis(x) for x in data.get("results") or []],
    }
    if include_months and not months:
        result["months"] = await _authorized(
            ctx,
            lambda token, pid, device: api.analysis_months(token, pid, device),
            action="analysis months",
        )
    return result


@clinic_tool(
    name="get_analysis",
    description=(
        "Детали результата анализа: показатели, сгруппированные по блокам (название, значение, "
        "единицы, референсный интервал, статус good/bad/none, комментарии) и файлы результата "
        "(PDF-ссылки). analyze_id берётся из list_analyses."
    ),
)
async def get_analysis(ctx: Context, analyze_id: str) -> dict[str, Any]:
    data = await _authorized(
        ctx,
        lambda token, pid, device: api.analysis(token, pid, device, analyze_id),
        action=f"analysis {analyze_id}",
    )
    out = _slim_analysis(data)
    if data.get("comment"):
        out["comment"] = data["comment"]
    out["results"] = _slim_groups(data.get("results") or [])
    out["files"] = [
        _drop_none({"name": f.get("name"), "url": f.get("url"), "ext": f.get("ext")})
        for f in data.get("files") or []
        if isinstance(f, dict)
    ]
    return out


@clinic_tool(
    name="get_analysis_param",
    description=(
        "История одного показателя по времени (динамика): значения, единицы, референсный "
        "интервал и статус по каждой дате. param_id берётся из get_analysis."
    ),
)
async def get_analysis_param(ctx: Context, param_id: str) -> dict[str, Any]:
    points = await _authorized(
        ctx,
        lambda token, pid, device: api.analysis_param(token, pid, device, param_id),
        action=f"param {param_id}",
    )
    first = points[0] if points else {}
    return {
        "param_id": first.get("param_id", param_id),
        "name": first.get("name"),
        "unit": first.get("unit"),
        "points": [_slim_point(p) for p in points],
    }



# ------------------------------------------------- инструментальные обследования

def _protocol_text(encoded: str | None) -> str:
    """Поле html в instrumental/ — base64(HTML). Достаём читаемый текст протокола."""
    if not encoded:
        return ""
    try:
        raw = base64.b64decode(encoded).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""
    if "<" not in raw:
        return raw.strip()
    text = re.sub(r"<br\s*/?>", "\n", raw)
    text = re.sub(r"</p>", "\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _slim_research(item: dict[str, Any], *, with_text: bool = False) -> dict[str, Any]:
    doctor = item.get("doctor") or {}
    fio = " ".join(
        part for part in (
            doctor.get("last_name"), doctor.get("first_name"), doctor.get("middle_name")
        ) if part
    )
    files = [
        _drop_none({"name": a.get("filename"), "url": a.get("file_link")})
        for a in item.get("attachments") or []
        if isinstance(a, dict)
    ]
    out = _drop_none({
        "id": item.get("id"),
        "date": item.get("date"),
        "title": item.get("title"),
        "subtitle": item.get("subtitle"),
        "specialty": (item.get("specialty") or {}).get("title"),
        "doctor": fio or None,
        "files": files,
        "file_link": item.get("file_link"),
        "can_send_to_email": item.get("can_send_to_email"),
        "visit_id": item.get("visit_id"),
    })
    if with_text:
        text = _protocol_text(item.get("html"))
        if text:
            out["text"] = text
    return out


async def _all_instrumental(token: str, pid: Any, device: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    offset = 0
    while True:
        page = await api.instrumental(token, pid, device, limit=100, offset=offset)
        chunk = page.get("items") or []
        items.extend(chunk)
        if not chunk or len(items) >= int(page.get("count") or 0):
            return items
        offset += len(chunk)


@clinic_tool(
    name="list_instrumental",
    description=(
        "Инструментальные обследования (КТ, МРТ, УЗИ, рентген, ЭКГ) из медкарты: дата, вид, "
        "специализация, врач, файлы (PDF-протоколы). Фильтры months (YYYY-MM), search, "
        "limit/offset; возвращает count, items и доступные months. Текст протокола — "
        "в get_instrumental."
    ),
)
async def list_instrumental(
    ctx: Context,
    months: str | None = None,
    search: str | None = None,
    limit: int = 20,
    offset: int = 0,
    include_months: bool = True,
) -> dict[str, Any]:
    data = await _authorized(
        ctx,
        lambda token, pid, device: api.instrumental(
            token, pid, device, months=months, search=search, limit=limit, offset=offset
        ),
        action="instrumental",
    )
    result: dict[str, Any] = {
        "count": data.get("count", len(data.get("items") or [])),
        "items": [_slim_research(x) for x in data.get("items") or []],
    }
    if include_months and not months:
        result["months"] = await _authorized(
            ctx,
            lambda token, pid, device: api.instrumental_months(token, pid, device),
            action="instrumental months",
        )
    return result


@clinic_tool(
    name="get_instrumental",
    description=(
        "Протокол инструментального обследования целиком: расшифрованный текст заключения "
        "(поле html в base64 превращается в читаемый текст) и файлы PDF. "
        "protocol_id берётся из list_instrumental."
    ),
)
async def get_instrumental(ctx: Context, protocol_id: str) -> dict[str, Any]:
    items = await _authorized(ctx, _all_instrumental, action=f"instrumental {protocol_id}")
    item = next((x for x in items if str(x.get("id")) == str(protocol_id)), None)
    if item is None:
        raise ToolError(f"Обследование {protocol_id} не найдено в медкарте")
    return _slim_research(item, with_text=True)



# ------------------------------------------------------------------ визиты

def _fio(person: dict[str, Any] | None) -> str | None:
    person = person or {}
    name = " ".join(
        part for part in (
            person.get("last_name"), person.get("first_name"), person.get("middle_name")
        ) if part
    )
    return name or None


def _clinic(clinic: dict[str, Any] | None) -> dict[str, Any] | None:
    if not clinic:
        return None
    return _drop_none({
        "id": clinic.get("id"),
        "title": clinic.get("title"),
        "short": clinic.get("title_short"),
        "address": clinic.get("address"),
    })


def _visit_summary(item: dict[str, Any]) -> dict[str, Any]:
    protocols = item.get("protocols") or []
    return _drop_none({
        "id": item.get("id"),
        "date": item.get("date"),
        "doctor": _fio(item.get("doctor")),
        "specialty": (item.get("specialty") or {}).get("title"),
        "clinic": _clinic(item.get("clinic")),
        "rating": item.get("rating"),
        "results": {
            "protocols": len(protocols),
            "analyzes": len(item.get("analyzes") or []),
            "prescriptions": len(item.get("prescriptions") or []),
            "directions": len(item.get("directions") or []),
            "services": len(item.get("services") or []),
        },
        "can_send_to_email": item.get("can_send_to_email"),
    })


def _visit_protocols(protocols: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for p in protocols or []:
        files = [
            _drop_none({"name": a.get("filename"), "url": a.get("file_link")})
            for a in p.get("attachments") or []
            if isinstance(a, dict)
        ]
        if not files and p.get("file_link"):
            files = [_drop_none({"name": p.get("filename"), "url": p.get("file_link")})]
        text = _protocol_text(p.get("html"))
        out.append(_drop_none({
            "id": p.get("id"),
            "title": p.get("title"),
            "subtitle": p.get("subtitle") or None,
            "status_title": p.get("status_title") or None,
            "files": files,
            "text": text or None,
        }))
    return out


def _visit_prescriptions(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for p in items or []:
        medicine = p.get("medicine") or {}
        out.append(_drop_none({
            "id": p.get("id"),
            "medicine": medicine.get("name"),
            "form": medicine.get("form"),
            "instruction_short": p.get("instruction_short"),
            "instruction_full": p.get("instruction_full"),
            "start": p.get("startOfMedication"),
            "cancelled": p.get("cancelled") or None,
            "comment": p.get("comment"),
        }))
    return out


def _visit_analyzes(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        _drop_none({
            "id": a.get("id"),
            "name": a.get("name"),
            "group": a.get("group"),
            "sub_title": a.get("sub_title"),
            "status": a.get("status"),
            "status_name": a.get("status_name"),
        })
        for a in items or []
    ]


def _visit_directions(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        _drop_none({
            "id": d.get("id"),
            "title": d.get("title"),
            "group": d.get("group"),
            "planned": d.get("planned"),
            "record": d.get("record"),
        })
        for d in items or []
    ]


def _visit_services(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        _drop_none({
            "title": s.get("title"),
            "price": s.get("price"),
            "is_paid": s.get("is_paid"),
        })
        for s in items or []
    ]


@clinic_tool(
    name="list_visits",
    description=(
        "История посещений врачей: дата, врач, специальность, клиника, рейтинг и состав "
        "результатов (сколько протоколов, анализов, назначений, направлений, услуг). "
        "Фильтры months (YYYY-MM), search, limit/offset; возвращает count, items и months. "
        "Детали и тексты — в get_visit."
    ),
)
async def list_visits(
    ctx: Context,
    months: str | None = None,
    search: str | None = None,
    limit: int = 20,
    offset: int = 0,
    include_months: bool = True,
) -> dict[str, Any]:
    data = await _authorized(
        ctx,
        lambda token, pid, device: api.visits(
            token, pid, device, months=months, search=search, limit=limit, offset=offset
        ),
        action="visits",
    )
    result: dict[str, Any] = {
        "count": data.get("count", len(data.get("visits") or [])),
        "items": [_visit_summary(v) for v in data.get("visits") or []],
    }
    if include_months and not months:
        result["months"] = await _authorized(
            ctx,
            lambda token, pid, device: api.visits_months(token, pid, device),
            action="visits months",
        )
    return result


@clinic_tool(
    name="get_visit",
    description=(
        "Полная информация о визите: протоколы (текст рекомендаций/итогов и PDF), результаты "
        "анализов, назначения с инструкциями, выданные направления и оказанные услуги. "
        "visit_id берётся из list_visits."
    ),
)
async def get_visit(ctx: Context, visit_id: str) -> dict[str, Any]:
    visit = await _authorized(
        ctx,
        lambda token, pid, device: api.visit(token, pid, device, visit_id),
        action=f"visit {visit_id}",
    )
    out = _visit_summary(visit)
    out["protocols"] = _visit_protocols(visit.get("protocols") or [])
    out["analyzes"] = _visit_analyzes(visit.get("analyzes") or [])
    out["prescriptions"] = _visit_prescriptions(visit.get("prescriptions") or [])
    out["directions"] = _visit_directions(visit.get("directions") or [])
    out["services"] = _visit_services(visit.get("services") or [])
    return out



# ------------------------------------------------------------------- запись

MSK = timezone(timedelta(hours=3))


def _today() -> _date:
    return datetime.now(MSK).date()


def _parse_date(value: str | None, default: _date | None = None) -> _date:
    if not value:
        return default or _today()
    text = value.strip().lower()
    today = _today()
    if text in ("today", "сегодня"):
        return today
    if text in ("tomorrow", "завтра"):
        return today + timedelta(days=1)
    if text in ("after_tomorrow", "послезавтра"):
        return today + timedelta(days=2)
    for fmt in ("%Y-%m-%d", "%d.%m.%Y"):
        try:
            return datetime.strptime(value.strip(), fmt).date()
        except ValueError:
            pass
    try:  # dd.mm -> текущий год, а если дата уже прошла — следующий
        d = datetime.strptime(value.strip(), "%d.%m").date()
        candidate = d.replace(year=today.year)
        return candidate if candidate >= today else d.replace(year=today.year + 1)
    except ValueError:
        raise ToolError(f"Не понял дату {value!r}: нужен YYYY-MM-DD, DD.MM или today/tomorrow") from None


def _date_range(
    date_str: str | None, date_from: str | None, date_to: str | None, days: int
) -> list[_date]:
    if date_str:
        return [_parse_date(date_str)]
    start = _parse_date(date_from, _today() + timedelta(days=1))
    end = _parse_date(date_to, start + timedelta(days=max(days, 1) - 1))
    if end < start:
        end = start
    if (end - start).days > 30:
        end = start + timedelta(days=30)
    return [start + timedelta(days=i) for i in range((end - start).days + 1)]


def _haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _slim_clinic(c: dict[str, Any], distance_km: float | None = None) -> dict[str, Any]:
    loc = c.get("location") or {}
    return _drop_none({
        "id": c.get("id"),
        "title": c.get("title"),
        "short": c.get("title_short"),
        "address": c.get("address"),
        "subway": c.get("subway"),
        "phone": c.get("phone"),
        "lat": loc.get("lat"),
        "lng": loc.get("lng"),
        "distance_km": round(distance_km, 2) if distance_km is not None else None,
    })


def _slim_doctor(d: dict[str, Any]) -> dict[str, Any]:
    return _drop_none({
        "id": d.get("id"),
        "fio": _fio(d),
        "last_name": d.get("last_name"),
        "first_name": d.get("first_name"),
        "middle_name": d.get("middle_name"),
        "rating": d.get("rating"),
        "experience": d.get("experience"),
        "avatar": d.get("avatar"),
    })


async def _resolve_doctor(token: str, pid: Any, device: str, value: str | int) -> dict[str, Any]:
    """Принимает id врача или часть ФИО, возвращает карточку doctor."""
    if isinstance(value, int) or str(value).isdigit():
        return {"id": int(value)}
    found = await api.scheduler_search(token, pid, device, search=str(value), limit=20)
    doctors = [
        (x.get("doctor") or {}) for x in found.get("doctors") or [] if isinstance(x, dict)
    ]
    query = str(value).strip().lower()
    matches = [d for d in doctors if query in (_fio(d) or "").lower()]
    if not matches:
        matches = doctors
    if not matches:
        raise ToolError(f"Врач {value!r} не найден")
    return matches[0]


async def _resolve_specialty(token: str, pid: Any, device: str, value: str | int) -> dict[str, Any]:
    if isinstance(value, int) or str(value).isdigit():
        return {"id": int(value)}
    index = await api._request(
        "GET", "scheduler/index/", device=device, token=token, pid=pid
    )
    specs = (index or {}).get("specs") or []
    query = str(value).strip().lower()
    exact = [s for s in specs if (s.get("title") or "").lower() == query]
    if exact:
        return exact[0]
    partial = [s for s in specs if query in (s.get("title") or "").lower()]
    if not partial:
        raise ToolError(f"Специальность {value!r} не найдена")
    return sorted(partial, key=lambda s: (s.get("order") or 99))[0]


async def _resolve_doctor_cached(ctx: Context, doctor: str) -> dict[str, Any]:
    return await _authorized(
        ctx, lambda t, p, d: _resolve_doctor(t, p, d, doctor), action="resolve doctor"
    )


async def _clinics_list(token: str, pid: Any, device: str) -> list[dict[str, Any]]:
    return await api.clinics(token, pid, device)


@clinic_tool(
    name="list_active_appointments",
    description=(
        "Предстоящие записи на приём: дата и время, врач, специальность, клиника с адресом, "
        "кабинет, длительность, привязанные направления."
    ),
)
async def list_active_appointments(ctx: Context) -> dict[str, Any]:
    items = await _authorized(
        ctx, lambda token, pid, device: api.active_appointments(token, pid, device),
        action="active appointments",
    )
    return {
        "count": len(items),
        "items": [
            _drop_none({
                "id": a.get("id"),
                "date": a.get("date"),
                "doctor": _fio(a.get("doctor")),
                "specialty": (a.get("specialty") or {}).get("title"),
                "clinic": _clinic(a.get("clinic")),
                "cabinet": a.get("cabinet"),
                "duration": a.get("duration"),
                "due_date": a.get("due_date"),
                "referrals": [
                    (r.get("title") or r.get("name"))
                    for r in a.get("referrals_list") or []
                ] or None,
            })
            for a in items
        ],
    }


@clinic_tool(
    name="find_doctors",
    description=(
        "Поиск врачей по фамилии или специальности (например, «кардиолог», «Лукьянчиков»). "
        "Возвращает id, ФИО, рейтинг, стаж и специальности. id дальше используется в find_slots."
    ),
)
async def find_doctors(
    ctx: Context, query: str, clinic_id: int | None = None, limit: int = 20
) -> dict[str, Any]:
    data = await _authorized(
        ctx,
        lambda token, pid, device: api.scheduler_search(
            token, pid, device, search=query, clinic=clinic_id, limit=limit
        ),
        action=f"find doctors {query}",
    )
    query_low = query.strip().lower()
    doctors = []
    for item in data.get("doctors") or []:
        d = dict(item.get("doctor") or {})
        d["specializations"] = item.get("specializations") or []
        if not query_low:
            doctors.append(d)
            continue
        haystack = (_fio(d) or "").lower() + " " + " ".join(
            (x.get("title") or "").lower() for x in d["specializations"]
        )
        if query_low in haystack:
            doctors.append(d)
    return {
        "count": data.get("count"),
        "doctors": [
            _drop_none({
                **_slim_doctor(d),
                "specialties": [s.get("title") for s in d.get("specializations") or []],
            })
            for d in doctors
        ],
        "specialties": [
            {"id": s.get("id"), "title": s.get("title")} for s in data.get("specialties") or []
        ][:10],
    }


@clinic_tool(
    name="get_doctor",
    description=(
        "Карточка врача: ФИО, рейтинг, стаж, фото (URL), специальности, цены приёма, "
        "для какого возраста, что лечит и какие услуги оказывает, клиники с адресами и часами."
    ),
)
async def get_doctor(ctx: Context, doctor_id: int) -> dict[str, Any]:
    data = await _authorized(
        ctx,
        lambda token, pid, device: api.doctor(token, pid, device, doctor_id),
        action=f"doctor {doctor_id}",
    )
    specs = data.get("specializations") or []
    titles = {s.get("id"): s.get("title") for s in specs}

    def split_lines(values: list[Any] | None) -> list[str] | None:
        out: list[str] = []
        for value in values or []:
            for line in str(value).splitlines():
                line = line.strip()
                if line and line not in out:
                    out.append(line)
        return out or None

    clinics = []
    for c in data.get("clinics") or []:
        item = _slim_clinic(c)
        today = (c.get("worktime_v2") or {}).get("today")
        if today:
            item["today"] = today
        clinics.append(item)

    infos = []
    for info in data.get("infos") or []:
        infos.append(_drop_none({
            "specialty": titles.get(info.get("specialty_id")),
            "price": info.get("price"),
            "patient_age": info.get("patient_age"),
            "services": split_lines(info.get("services")),
            "diseases": split_lines(info.get("diseases") or info.get("disease")),
        }))

    return _drop_none({
        **_slim_doctor(data.get("doctor") or {}),
        "available": (data.get("doctor") or {}).get("available"),
        "specialties": [s.get("title") for s in specs],
        "clinics": clinics,
        "infos": infos,
    })


@clinic_tool(
    name="get_doctor_photo",
    description=(
        "Возвращает фотографию врача картинкой (MCP Image): скачивает аватар из карточки врача. "
        "Если у врача нет фото — понятная ошибка."
    ),
)
async def get_doctor_photo(ctx: Context, doctor_id: int):
    data = await _authorized(
        ctx,
        lambda t, p, d: api.doctor(t, p, d, doctor_id),
        action=f"doctor photo {doctor_id}",
    )
    doctor = data.get("doctor") or {}
    avatar = doctor.get("avatar")
    if not avatar:
        raise ToolError(f"У врача {doctor_id} нет фото")
    raw, mime = await api.download(avatar)
    fmt = mime.split("/")[-1] if mime.startswith("image/") else "png"
    return Image(data=raw, format=fmt)


@clinic_tool(
    name="list_clinics",
    description=(
        "Каталог клиник: адрес, метро, телефон, координаты. Если передать near_lat/near_lng "
        "(координаты дома), список сортируется по расстоянию и в нём появляется distance_km."
    ),
)
async def list_clinics(
    ctx: Context, near_lat: float | None = None, near_lng: float | None = None
) -> dict[str, Any]:
    clinics = await _authorized(
        ctx, lambda token, pid, device: _clinics_list(token, pid, device), action="clinics"
    )
    out = []
    for c in clinics:
        loc = c.get("location") or {}
        distance = None
        if near_lat is not None and near_lng is not None and loc.get("lat") and loc.get("lng"):
            distance = _haversine(near_lat, near_lng, loc["lat"], loc["lng"])
        item = _slim_clinic(c, distance)
        wt = c.get("worktime_v2") or {}
        if wt.get("today"):
            item["today"] = wt["today"]
        out.append(item)
    if near_lat is not None and near_lng is not None:
        out.sort(key=lambda x: x.get("distance_km") or 1e9)
    return {"count": len(out), "clinics": out}


@clinic_tool(
    name="find_slots",
    description=(
        "Свободные слоты на приём. Можно задать врача (id или фамилию), специальность (id или "
        "название, напр. «кардиолог»), клинику (id) или точку near_lat/near_lng — тогда сервер "
        "сам возьмёт max_clinics ближайших клиник. Даты: date (YYYY-MM-DD / today / tomorrow) "
        "или диапазон date_from..date_to/days. Фильтры времени: after_time/before_time (HH:MM), "
        "day_part (0 — весь день, 1 — утро, 2 — вечер). Возвращает плоский список слотов с "
        "schedule_id — он нужен для book_appointment."
    ),
)
async def find_slots(
    ctx: Context,
    doctor: str | None = None,
    specialty: str | int | None = None,
    clinic_id: int | None = None,
    near_lat: float | None = None,
    near_lng: float | None = None,
    max_clinics: int = 3,
    date: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    days: int = 14,
    day_part: int = 0,
    after_time: str | None = None,
    before_time: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    dates = _date_range(date, date_from, date_to, days)

    async def run(token: str, pid: Any, device: str) -> dict[str, Any]:
        doc = await _resolve_doctor(token, pid, device, doctor) if doctor else None
        spec = await _resolve_specialty(token, pid, device, specialty) if specialty else None

        clinic_ids: list[int] = []
        clinic_titles: dict[int, dict[str, Any]] = {}
        if near_lat is not None and near_lng is not None:
            all_clinics = await _clinics_list(token, pid, device)
            ranked = []
            for c in all_clinics:
                loc = c.get("location") or {}
                if not (loc.get("lat") and loc.get("lng")):
                    continue
                ranked.append((_haversine(near_lat, near_lng, loc["lat"], loc["lng"]), c))
            ranked.sort(key=lambda x: x[0])
            for dist, c in ranked[: max(1, max_clinics)]:
                clinic_ids.append(int(c["id"]))
                clinic_titles[int(c["id"])] = _slim_clinic(c, dist)
        elif clinic_id:
            clinic_ids = [int(clinic_id)]

        body: dict[str, Any] = {
            "specs": [int(spec["id"])] if spec else [],
            "clinics": clinic_ids,
            "dates": [d.isoformat() for d in dates],
            "day_part": day_part,
            "referrals_list": [],
        }
        if doc:
            body["doctor"] = int(doc["id"])

        try:
            pre = await api.pre_search_kvants(token, pid, device, body)
            found = await api.search_kvants(token, pid, device, body)
        except ApiError as exc:
            return {"error": exc.code, "text": exc.text, "body": body}

        slots = []
        for group in found.get("schedules") or []:
            group_doctor = group.get("doctor") or {}
            group_spec = (group.get("specialty") or {}).get("title")
            for quant in group.get("quants") or []:
                q_clinic = quant.get("clinic") or {}
                for s in quant.get("schedules") or []:
                    start = s.get("dt_start") or ""
                    slots.append({
                        "start": start,
                        "date": start[:10],
                        "time": start[11:16],
                        "duration": s.get("duration"),
                        "schedule_id": s.get("raspisanie_id"),
                        "doctor_id": group_doctor.get("id") or (doc or {}).get("id"),
                        "doctor": _fio(group_doctor) or (_fio(doc) if doc else None),
                        "specialty": group_spec or (spec or {}).get("title"),
                        "clinic_id": q_clinic.get("id"),
                        "clinic": q_clinic.get("title_short") or q_clinic.get("title"),
                        "address": q_clinic.get("address"),
                        "warning": (quant.get("warning") or {}).get("text"),
                    })
        if after_time:
            slots = [s for s in slots if s["time"] >= after_time]
        if before_time:
            slots = [s for s in slots if s["time"] <= before_time]
        slots.sort(key=lambda s: s["start"])
        return {
            "pre_count": (pre or {}).get("count"),
            "dates": [d.isoformat() for d in dates],
            "doctor": _fio(doc) if doc else None,
            "specialty": (spec or {}).get("title"),
            "clinics": list(clinic_titles.values()) or None,
            "count": len(slots),
            "slots": slots[:limit],
        }

    result = await _authorized(ctx, run, action="slots")
    if not result.get("error"):
        return _drop_none(result)

    # Бэкенд расписания недоступен (обычно error 4) — отдаём хотя бы график врача.
    worktime = []
    note = f"Расписание временно недоступно ({result.get('text')}, код {result.get('error')})"
    if doctor and clinic_id:
        try:
            doc = await _resolve_doctor_cached(ctx, doctor)
            spec_id = 0
            if specialty:
                try:
                    spec = await _authorized(
                        ctx,
                        lambda t, p, dev: _resolve_specialty(t, p, dev, specialty),
                        action="resolve specialty",
                    )
                    spec_id = int(spec["id"])
                except Exception:  # noqa: BLE001
                    spec_id = 0
            for d in dates[:3]:
                wt = await _authorized(
                    ctx,
                    lambda t, p, dev, dd=d: api.worktime(
                        t, p, dev, doctor=int(doc["id"]),
                        spec=spec_id, clinic=int(clinic_id), date=dd.isoformat(),
                    ),
                    action="worktime",
                )
                if wt.get("worktime"):
                    worktime.append({"date": d.isoformat(), "worktime": wt["worktime"]})
        except Exception as exc:  # noqa: BLE001 - подсказка не обязательна
            log.warning("worktime fallback failed: %s", exc)
            worktime = []
    return {
        "count": 0,
        "slots": [],
        "unavailable": True,
        "reason": note,
        "dates": [d.isoformat() for d in dates],
        "worktime": worktime or None,
    }


@clinic_tool(
    name="book_appointment",
    writes=True,
    description=(
        "Создаёт запись на приём по schedule_id из find_slots. Это реальная запись в клинику: "
        "вызывайте только по явной просьбе пользователя и с confirm=true. duration берите из "
        "того же слота. Возвращает id записи и данные приёма."
    ),
)
async def book_appointment(
    ctx: Context,
    schedule_id: int,
    duration: int,
    comment: str | None = None,
    record_id: int | None = None,
    confirm: bool = False,
) -> dict[str, Any]:
    if not confirm:
        raise ToolError("Запись не создана: нужен confirm=true (это реальная запись в клинику)")
    body = {k: v for k, v in {
        "comment": comment,
        "duration": int(duration),
        "record_id": int(record_id) if record_id else None,
        "raspisanie_id": int(schedule_id),
        "referrals_list": [],
    }.items() if v is not None}
    data = await _authorized(
        ctx,
        lambda t, p, d: api.register_appointment(t, p, d, body),
        action=f"book {schedule_id}",
    )
    appointment = (data or {}).get("patient_appointment") or {}
    return _drop_none({
        "record_id": appointment.get("id"),
        "parking_available": data.get("is_parking_available"),
        "raw": data,
    })


@clinic_tool(
    name="cancel_appointment",
    writes=True,
    description=(
        "Отменяет запись по record_id (id из list_active_appointments). Требует confirm=true."
    ),
)
async def cancel_appointment(ctx: Context, record_id: int, confirm: bool = False) -> dict[str, Any]:
    if not confirm:
        raise ToolError("Отмена не выполнена: нужен confirm=true")
    await _authorized(
        ctx,
        lambda t, p, d: api.cancel_appointment(t, p, d, record_id),
        action=f"cancel {record_id}",
    )
    return {"cancelled": record_id}



# ------------------------------------------------- назначения и документы

def _clean(value: Any) -> Any:
    """Рекурсивно убирает null-поля, чтобы ответы были компактнее."""
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


@clinic_tool(
    name="list_prescriptions",
    description=(
        "Назначения врача: активные (scope=active) или история (scope=history). "
        "Лекарство, форма, инструкция, дата начала, отменено/причина, врач и специальность. "
        "Фильтры search и months (YYYY-MM)."
    ),
)
async def list_prescriptions(
    ctx: Context,
    scope: str = "active",
    search: str | None = None,
    months: str | None = None,
    limit: int = 50,
    offset: int = 0,
    include_months: bool = True,
) -> dict[str, Any]:
    data = await _authorized(
        ctx,
        lambda t, p, d: api.prescriptions(
            t, p, d, scope, search=search, months=months, limit=limit, offset=offset
        ),
        action=f"prescriptions {scope}",
    )
    items = data.get("prescriptions") or []
    result = {"count": data.get("count", len(items)), "items": _clean(items)[:limit]}
    if include_months and not months:
        result["months"] = await _authorized(
            ctx, lambda t, p, d: api.prescription_months(t, p, d), action="prescription months"
        )
    return result


@clinic_tool(
    name="prescription_reasons",
    description="Справочник причин отмены/изменения назначения и ссылка на соглашение.",
)
async def prescription_reasons(ctx: Context) -> dict[str, Any]:
    return await _authorized(
        ctx, lambda t, p, d: api.prescription_reasons(t, p, d), action="prescription reasons"
    )


@clinic_tool(
    name="list_documents",
    description=(
        "Документы медкарты: kind = all | medical_card_extract | analyses_results | "
        "patient_document | medical_document_copy | tax_deduction | terminate_contract. "
        "Фильтр months (YYYY-MM). Возвращает документы с файлами, статусом и данными заявки."
    ),
)
async def list_documents(
    ctx: Context,
    kind: str = "all",
    months: str | None = None,
    include_months: bool = True,
) -> dict[str, Any]:
    if kind not in DOC_VIEW_PATHS:
        raise ToolError(f"Неизвестный kind={kind!r}: {sorted(DOC_VIEW_PATHS)}")
    data = await _authorized(
        ctx,
        lambda t, p, d: api.documents(t, p, d, kind, months=months),
        action=f"documents {kind}",
    )
    docs = data.get("documents") or []
    result = {"count": data.get("count", len(docs)), "documents": _clean(docs)}
    if include_months and not months and kind == "all":
        result["months"] = await _authorized(
            ctx, lambda t, p, d: api.document_months(t, p, d, kind), action="document months"
        )
        result["types"] = await _authorized(
            ctx, lambda t, p, d: api.document_types(t, p, d), action="document types"
        )
    return result


@clinic_tool(
    name="send_document_email",
    writes=True,
    description=(
        "Отправляет готовый документ (выписку, справку, результат) на e-mail. "
        "kind — как в list_documents, document_id — id документа. В OAuth требуется confirm=true."
    ),
)
async def send_document_email(
    ctx: Context, kind: str, document_id: int, email: str, confirm: bool = False,
) -> dict[str, Any]:
    if kind not in DOC_VIEW_PATHS or kind == "all":
        raise ToolError("Укажите конкретный kind документа (не all)")
    await _authorized(
        ctx,
        lambda t, p, d: api.send_document(t, p, d, kind, document_id, email),
        action=f"send document {kind}/{document_id}",
    )
    return {"sent": True, "kind": kind, "document_id": document_id, "email": email}


@clinic_tool(
    name="order_tax_deduction",
    writes=True,
    description=(
        "Заказывает справку для налогового вычета за год (years). Нужен ИНН плательщика (inn). "
        "ФИО, дата рождения, e-mail и телефон по умолчанию берутся из профиля. Это реальная "
        "заявка в клинику — нужен confirm=true. Готовый документ потом виден в list_documents "
        "и отправляется через send_document_email."
    ),
)
async def order_tax_deduction(
    ctx: Context,
    year: str,
    inn: str,
    email: str | None = None,
    phone: str | None = None,
    comment: str | None = None,
    confirm: bool = False,
) -> dict[str, Any]:
    if not confirm:
        raise ToolError("Заявка не отправлена: нужен confirm=true (это реальный заказ справки)")

    async def order(token: str, pid: Any, device: str) -> dict[str, Any]:
        profile = await api.profile(token, pid, device)
        user = profile.get("user") or {}
        payload = {
            "payer_pid": user.get("pid"),
            "payer_f": user.get("last_name"),
            "payer_i": user.get("first_name"),
            "payer_o": user.get("patronymic"),
            "payer_birthday": user.get("birthday"),
            "payer_inn": inn,
            "patients": [{
                "pid": user.get("pid"),
                "f": user.get("last_name"),
                "i": user.get("first_name"),
                "o": user.get("patronymic"),
                "birthday": user.get("birthday"),
                "inn": inn,
                "relation": "Я",
            }],
            "years": str(year),
            "email": email or user.get("email"),
            "phone": phone or user.get("phone"),
            "comment": comment,
            "agree": True,
            "device": device,
        }
        payload = {k: v for k, v in payload.items() if v is not None}
        result = await api.order_tax_deduction(token, pid, device, payload)
        return {"ordered": True, "year": str(year), "email": payload.get("email"), "result": _clean(result)}

    return await _authorized(ctx, order, action="tax deduction")


@clinic_tool(
    name="list_support_themes",
    description="Темы обращений в поддержку (медицинский вопрос, техническая поддержка, жалоба и т.д.).",
)
async def list_support_themes(ctx: Context) -> dict[str, Any]:
    themes = await _authorized(
        ctx, lambda t, p, d: api.feedback_themes(t, p, d), action="support themes"
    )
    return {"count": len(themes), "themes": themes}


@clinic_tool(
    name="send_support_message",
    writes=True,
    description=(
        "Отправляет сообщение в поддержку «Семейного доктора» по теме theme_id "
        "(из list_support_themes). Это реальное обращение — нужен confirm=true."
    ),
)
async def send_support_message(
    ctx: Context, theme_id: int, message: str, confirm: bool = False
) -> dict[str, Any]:
    if not confirm:
        raise ToolError("Обращение не отправлено: нужен confirm=true")
    if not message.strip():
        raise ToolError("Пустое сообщение")
    await _authorized(
        ctx, lambda t, p, d: api.send_support(t, p, d, theme_id, message), action="support send"
    )
    return {"sent": True, "theme_id": theme_id}


# ------------------------------------------------- электронная очередь

@clinic_tool(
    name="eq_schedule",
    description=(
        "Электронная очередь: доступные кабинеты, врачи и специальности в клинике "
        "(для талона/очереди)."
    ),
)
async def eq_schedule(ctx: Context) -> dict[str, Any]:
    return _clean(await _authorized(ctx, lambda t, p, d: api.eq_schedule(t, p, d), action="eq schedule"))


@clinic_tool(
    name="eq_family_passes",
    description="Электронная очередь: карты/пропуска членов семьи, доступные для регистрации.",
)
async def eq_family_passes(ctx: Context) -> dict[str, Any]:
    return _clean(await _authorized(ctx, lambda t, p, d: api.eq_family(t, p, d), action="eq family"))


# ------------------------------------------------- чат с врачом

@clinic_tool(
    name="list_chats",
    description="Список чатов с врачами/клиникой: последнее сообщение, непрочитанные, участники.",
)
async def list_chats(ctx: Context, top: int = 20, type_chat_id: int = 0) -> dict[str, Any]:
    chats = await _authorized(
        ctx,
        lambda t, p, d: api.chats(t, p, d, type_chat_id=type_chat_id, top=top),
        action="chats",
    )
    return {"count": len(chats), "chats": _clean(chats)}


@clinic_tool(
    name="get_chat_messages",
    description="Сообщения чата по chat_id (из list_chats): текст, автор, время, вложения.",
)
async def get_chat_messages(ctx: Context, chat_id: int, top: int | None = None) -> dict[str, Any]:
    data = await _authorized(
        ctx, lambda t, p, d: api.chat_messages(t, p, d, chat_id, top=top), action=f"chat {chat_id}"
    )
    return _clean(data if isinstance(data, dict) else {"messages": data})


@clinic_tool(
    name="send_chat_message",
    writes=True,
    description=(
        "Отправляет сообщение в чат с врачом. Это реальное сообщение — нужен confirm=true."
    ),
)
async def send_chat_message(
    ctx: Context, chat_id: int, text: str, confirm: bool = False
) -> dict[str, Any]:
    if not confirm:
        raise ToolError("Сообщение не отправлено: нужен confirm=true")
    if not text.strip():
        raise ToolError("Пустое сообщение")
    result = await _authorized(
        ctx, lambda t, p, d: api.chat_send(t, p, d, chat_id, text), action=f"chat send {chat_id}"
    )
    return {"sent": True, "chat_id": chat_id, "result": _clean(result)}


# ------------------------------------------------- заявки в СК и витрина

@clinic_tool(
    name="list_sk_requests",
    description="Заявки на согласование услуг со страховыми компаниями (СК): список и статусы.",
)
async def list_sk_requests(ctx: Context) -> dict[str, Any]:
    requests = await _authorized(
        ctx, lambda t, p, d: api.sk_requests(t, p, d), action="sk requests"
    )
    states = await _authorized(ctx, lambda t, p, d: api.sk_states(t, p, d), action="sk states")
    return _clean({"requests": requests.get("requests") or [], "statuses": states.get("statuses") or []})


@clinic_tool(
    name="showcase",
    description=(
        "Витрина услуг: без параметров — группы услуг; group_id — услуги группы; "
        "query — поиск по названию."
    ),
)
async def showcase(
    ctx: Context, group_id: int | None = None, query: str | None = None
) -> dict[str, Any]:
    if query:
        data = await _authorized(
            ctx, lambda t, p, d: api.showcase_search(t, p, d, query), action="showcase search"
        )
        return _clean(data)
    if group_id:
        data = await _authorized(
            ctx, lambda t, p, d: api.showcase_services(t, p, d, group_id), action="showcase services"
        )
        return _clean(data)
    return _clean(await _authorized(ctx, lambda t, p, d: api.showcase_groups(t, p, d), action="showcase"))


@clinic_tool(
    name="list_promotions",
    description=(
        "Акции сети «Семейный доктор»: название, описание, срок действия, ссылка на страницу, "
        "клиники и специальности. Фильтры: clinic_id, category_id, gender (205 — мужчины, "
        "206 — женщины, 207 — дети). Возвращает также справочники filters."
    ),
)
async def list_promotions(
    ctx: Context,
    clinic_id: int | None = None,
    category_id: int | None = None,
    gender: int | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    data = await _authorized(ctx, lambda t, p, d: api.promotions(t, p, d), action="promotions")
    actions = data.get("actions") or []

    def matches(a: dict[str, Any]) -> bool:
        if clinic_id and a.get("clinics") and clinic_id not in a["clinics"]:
            return False
        if category_id and a.get("category") and category_id not in a["category"]:
            return False
        if gender:
            g = a.get("genders") or a.get("gender")
            if g and gender not in (g if isinstance(g, list) else [g]):
                return False
        return True

    items = []
    for a in actions:
        if not matches(a):
            continue
        items.append(_drop_none({
            "id": a.get("id"),
            "title": a.get("title"),
            "description": (a.get("description") or "").strip() or None,
            "start": a.get("start"),
            "end": a.get("end"),
            "end_text": a.get("end_text"),
            "url": a.get("detail_page_url"),
            "clinics": a.get("clinics"),
            "categories": a.get("category"),
        }))
    return {
        "count": len(items),
        "total": len(actions),
        "items": items[:limit],
        "filters": data.get("filters"),
    }


# ------------------------------------------------- счета

@clinic_tool(
    name="list_receipts",
    description="Счета (invoice), договоры (contract) и сметы (estimate) из раздела услуг.",
)
async def list_receipts(ctx: Context) -> dict[str, Any]:
    data = await _authorized(ctx, lambda t, p, d: api.receipts(t, p, d), action="receipts")
    return _clean({
        "invoice": data.get("invoice") or [],
        "contract": data.get("contract") or [],
        "estimate": data.get("estimate") or [],
    })


@clinic_tool(
    name="get_receipt",
    description=(
        "Детали счёта по receipt_id: kind = invoice | contract | estimate | course | analyzes | debt."
    ),
)
async def get_receipt(ctx: Context, kind: str, receipt_id: int) -> dict[str, Any]:
    if kind not in ("invoice", "contract", "estimate", "course", "analyzes", "debt"):
        raise ToolError("kind: invoice | contract | estimate | course | analyzes | debt")
    data = await _authorized(
        ctx, lambda t, p, d: api.receipt(t, p, d, kind, receipt_id), action=f"receipt {kind}"
    )
    return _clean(data)


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


def main() -> None:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for noisy in ("httpx", "httpcore", "mcp.server.lowlevel", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    allowed = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()]

    if allowed:
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=allowed
        )
    else:
        # Публичный деплой обычно стоит за reverse-proxy со своим Host.
        log.warning("ALLOWED_HOSTS не задан — DNS-rebinding protection отключена")
        security = TransportSecuritySettings(enable_dns_rebinding_protection=False)

    log.info("starting fdoctor-mcp on %s:%s (data=%s)", host, port, header_store().root)
    mcp.run(
        transport="streamable-http",
        host=host,
        port=port,
        stateless_http=True,
        transport_security=security,
    )


if __name__ == "__main__":
    main()
