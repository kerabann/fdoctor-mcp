"""HTTP-клиент API «Семейного доктора» (ru.fdoctor.fdocmob 2.6.1).

Контракт восстановлен из APK: базовый URL, заголовки Version/Build/Platform/Device/Sign,
вход через POST auth/sign_in-card/ и профиль через GET profile/.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from typing import Any

import httpx

BASE_URL = "https://app2-api.fdoctor.ru/api/fdma2/"

APP_VERSION = "2.6.1"
APP_BUILD = "2006001"
APP_PLATFORM = "android"


# Коды ошибок конверта, которые означают «токен больше не годится».
TOKEN_ERRORS = frozenset({1, 2})


class ApiError(RuntimeError):
    """Бизнес-ошибка API (конверт {"error": true, "error_code": ...})."""

    def __init__(self, code: int, text: str, payload: Any = None) -> None:
        super().__init__(f"API error {code}: {text}")
        self.code = code
        self.text = text
        self.payload = payload

    @property
    def is_token_error(self) -> bool:
        return self.code in TOKEN_ERRORS


def _path_id(value: str | int) -> str:
    identifier = str(value)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier):
        raise ApiError(-3, "Некорректный идентификатор записи")
    return identifier


def make_sign(device: str, ts_ms: int | None = None) -> str:
    """Sign = <ts>:<md5(device + ':' + ts + secret)> — как в kq.d."""
    ts = int(time.time() * 1000) if ts_ms is None else ts_ms
    signing_secret = os.getenv("FD_API_SIGN_SECRET")
    if not signing_secret:
        raise ApiError(-3, "Настройте FD_API_SIGN_SECRET на сервере")
    digest = hashlib.md5(f"{device}:{ts}{signing_secret}".encode()).hexdigest()
    return f"{ts}:{digest}"


DOC_VIEW_PATHS = {
    "all": "feedback/document/view/",
    "analyses_results": "feedback/document/view/analyses_results/",
    "medical_card_extract": "feedback/document/view/medical_card_extract/",
    "patient_document": "feedback/document/view/patient_document/",
    "medical_document_copy": "feedback/document/view/medical_document_copy/",
    "tax_deduction": "feedback/document/view/tax_deduction/",
    "terminate_contract": "feedback/document/view/terminate_contract/actual/",
}


class FdoctorClient:
    """Минимальный асинхронный клиент: вход по карте и профиль."""

    def __init__(self, base_url: str = BASE_URL, timeout: float = 30.0) -> None:
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self._http = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout, connect=10.0),
            headers={"User-Agent": "okhttp/4.12.1", "Accept": "*/*"},
            follow_redirects=True,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    # ------------------------------------------------------------------ http

    def _headers(
        self,
        device: str,
        token: str | None = None,
        pid: str | int | None = None,
    ) -> dict[str, str]:
        headers = {
            "Version": APP_VERSION,
            "Build": APP_BUILD,
            "Platform": APP_PLATFORM,
            "Device": device,
            "Sign": make_sign(device),
        }
        if token:
            headers["AccessToken"] = token
            if pid is not None:
                headers["pid"] = str(pid)
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        device: str,
        body: dict[str, Any] | None = None,
        token: str | None = None,
        pid: str | int | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        url = self.base_url + path.lstrip("/")
        headers = self._headers(device, token, pid)
        if body is not None:
            headers["Content-Type"] = "application/json; charset=UTF-8"
        # Как в приложении (kq.b): для GET pid всегда уходит query-параметром.
        if method.upper() == "GET" and pid is not None:
            params = {**(params or {}), "pid": pid}
        if params:
            params = {k: v for k, v in params.items() if v is not None}
        try:
            resp = await self._http.request(
                method, url, headers=headers, json=body, params=params
            )
        except httpx.HTTPError as exc:  # сеть, таймауты, TLS
            raise ApiError(-1, f"Сеть недоступна: {exc}") from exc

        if resp.status_code >= 500:
            raise ApiError(resp.status_code, f"HTTP {resp.status_code}: {resp.text[:200]}")

        try:
            envelope = resp.json()
        except ValueError as exc:
            raise ApiError(-2, f"Не-JSON ответ ({resp.status_code}): {resp.text[:200]}") from exc

        if envelope.get("error"):
            raise ApiError(
                int(envelope.get("error_code") or 0),
                str(envelope.get("error_text") or ""),
                envelope.get("response"),
            )
        return envelope.get("response")

    # ----------------------------------------------------------------- flows

    async def login(self, card_number: str, password: str, device: str) -> dict[str, Any]:
        """POST auth/sign_in-card/ -> {access_token, user}."""
        result = await self._request(
            "POST",
            "auth/sign_in-card/",
            device=device,
            body={"card_number": card_number, "code": password},
        )
        if not isinstance(result, dict) or not result.get("access_token"):
            raise ApiError(-3, "Неожиданный ответ на вход: нет access_token", result)
        return result

    async def profile(
        self, token: str, pid: str | int | None, device: str
    ) -> dict[str, Any]:
        """GET profile/ -> {user: {...}}."""
        result = await self._request(
            "GET", "profile/", device=device, token=token, pid=pid, params={"pid": pid}
        )
        if not isinstance(result, dict) or "user" not in result:
            raise ApiError(-3, "Неожиданный ответ profile/", result)
        return result

    async def directions(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        specs: str | None = None,
    ) -> list[dict[str, Any]]:
        """GET directions/ -> список направлений (ReferralsListData.directions)."""
        result = await self._request(
            "GET",
            "directions/",
            device=device,
            token=token,
            pid=pid,
            params={"pid": pid, "specs": specs},
        )
        items = result.get("directions") if isinstance(result, dict) else result
        if not isinstance(items, list):
            raise ApiError(-3, "Неожиданный ответ directions/", result)
        return items

    # ------------------------------------------------------------ analyses

    async def analysis_months(
        self, token: str, pid: str | int | None, device: str
    ) -> list[str]:
        """GET analyzes/months/ -> список доступных месяцев (YYYY-MM)."""
        result = await self._request(
            "GET", "analyzes/months/", device=device, token=token, pid=pid
        )
        months = result.get("months") if isinstance(result, dict) else result
        return [str(m) for m in months] if isinstance(months, list) else []

    async def analyses(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        *,
        months: str | None = None,
        search: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        """GET analyzes/ -> {count, results, params}."""
        result = await self._request(
            "GET",
            "analyzes/",
            device=device,
            token=token,
            pid=pid,
            params={
                "pid": pid,
                "months": months,
                "search": search,
                "limit": limit,
                "offset": offset,
            },
        )
        if not isinstance(result, dict) or "results" not in result:
            raise ApiError(-3, "Неожиданный ответ analyzes/", result)
        return result

    async def analysis(
        self, token: str, pid: str | int | None, device: str, analysis_id: str | int
    ) -> dict[str, Any]:
        """GET analyzes/{id}/ -> анализ с показателями (results) и файлами (files)."""
        result = await self._request(
            "GET", f"analyzes/{_path_id(analysis_id)}/", device=device, token=token, pid=pid
        )
        if not isinstance(result, dict) or "id" not in result:
            raise ApiError(-3, "Неожиданный ответ analyzes/{id}/", result)
        return result

    async def analysis_param(
        self, token: str, pid: str | int | None, device: str, param_id: str | int
    ) -> list[dict[str, Any]]:
        """GET analyzes/params/{paramId}/ -> история показателя по времени."""
        result = await self._request(
            "GET", f"analyzes/params/{_path_id(param_id)}/", device=device, token=token, pid=pid
        )
        if not isinstance(result, list):
            raise ApiError(-3, "Неожиданный ответ analyzes/params/", result)
        return result

    # -------------------------------------------------------- instrumental

    async def instrumental_months(
        self, token: str, pid: str | int | None, device: str
    ) -> list[str]:
        """GET instrumental/months/ -> доступные месяцы (YYYY-MM)."""
        result = await self._request(
            "GET", "instrumental/months/", device=device, token=token, pid=pid
        )
        months = result.get("months") if isinstance(result, dict) else result
        return [str(m) for m in months] if isinstance(months, list) else []

    async def instrumental(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        *,
        months: str | None = None,
        search: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        """GET instrumental/ -> {count, items} с протоколами обследований."""
        result = await self._request(
            "GET",
            "instrumental/",
            device=device,
            token=token,
            pid=pid,
            params={
                "pid": pid,
                "months": months,
                "search": search,
                "limit": limit,
                "offset": offset,
            },
        )
        if not isinstance(result, dict) or "items" not in result:
            raise ApiError(-3, "Неожиданный ответ instrumental/", result)
        return result

    # ---------------------------------------------------------------- визиты

    async def visits_months(
        self, token: str, pid: str | int | None, device: str
    ) -> list[str]:
        """GET visits/months/ -> доступные месяцы (YYYY-MM)."""
        result = await self._request(
            "GET", "visits/months/", device=device, token=token, pid=pid
        )
        months = result.get("months") if isinstance(result, dict) else result
        return [str(m) for m in months] if isinstance(months, list) else []

    async def visits(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        *,
        months: str | None = None,
        search: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        """GET visits/ -> {count, visits}."""
        result = await self._request(
            "GET",
            "visits/",
            device=device,
            token=token,
            pid=pid,
            params={
                "pid": pid,
                "months": months,
                "search": search,
                "limit": limit,
                "offset": offset,
            },
        )
        if not isinstance(result, dict) or "visits" not in result:
            raise ApiError(-3, "Неожиданный ответ visits/", result)
        return result

    async def visit(
        self, token: str, pid: str | int | None, device: str, visit_id: str | int
    ) -> dict[str, Any]:
        """GET visits/{id}/ -> {visit: {...}}."""
        result = await self._request(
            "GET", f"visits/{_path_id(visit_id)}/", device=device, token=token, pid=pid
        )
        visit = result.get("visit") if isinstance(result, dict) else None
        if not isinstance(visit, dict):
            raise ApiError(-3, "Неожиданный ответ visits/{id}/", result)
        return visit

    # ---------------------------------------------------------------- запись

    async def active_appointments(
        self, token: str, pid: str | int | None, device: str
    ) -> list[dict[str, Any]]:
        """GET scheduler/records/active/ -> предстоящие записи."""
        result = await self._request(
            "GET", "scheduler/records/active/", device=device, token=token, pid=pid
        )
        records = result.get("records") if isinstance(result, dict) else result
        return records if isinstance(records, list) else []

    async def scheduler_search(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        *,
        search: str | None = None,
        clinic: int | None = None,
        doctor: int | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        """GET scheduler/search/ -> {count, doctors, specialties, services}."""
        result = await self._request(
            "GET",
            "scheduler/search/",
            device=device,
            token=token,
            pid=pid,
            params={
                "pid": pid,
                "search": search,
                "clinic": clinic,
                "doctor": doctor,
                "limit": limit,
                "offset": offset,
            },
        )
        if not isinstance(result, dict):
            raise ApiError(-3, "Неожиданный ответ scheduler/search/", result)
        return result

    async def clinics(
        self, token: str, pid: str | int | None, device: str
    ) -> list[dict[str, Any]]:
        """GET clinics/ -> каталог клиник с адресами и координатами."""
        result = await self._request(
            "GET", "clinics/", device=device, token=token, pid=pid
        )
        clinics = result.get("clinics") if isinstance(result, dict) else result
        return clinics if isinstance(clinics, list) else []

    async def doctor(
        self, token: str, pid: str | int | None, device: str, doctor_id: str | int
    ) -> dict[str, Any]:
        """GET doctors/{id}/ -> карточка врача."""
        result = await self._request(
            "GET", f"doctors/{doctor_id}/", device=device, token=token, pid=pid
        )
        if not isinstance(result, dict) or "doctor" not in result:
            raise ApiError(-3, "Неожиданный ответ doctors/{id}/", result)
        return result

    async def worktime(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        *,
        doctor: int,
        spec: int,
        clinic: int,
        date: str,
    ) -> dict[str, Any]:
        """GET scheduler/worktime/ -> график врача на дату (YYYY-MM-DD)."""
        result = await self._request(
            "GET",
            "scheduler/worktime/",
            device=device,
            token=token,
            pid=pid,
            params={
                "pid": pid,
                "doctor": doctor,
                "spec": spec,
                "clinic": clinic,
                "date": date,
            },
        )
        return result if isinstance(result, dict) else {}

    async def scheduler_days(
        self, token: str, pid: str | int | None, device: str, body: dict[str, Any]
    ) -> dict[str, Any]:
        """POST scheduler/v2/days/ -> доступность по дням."""
        return await self._request(
            "POST", "scheduler/v2/days/", device=device, token=token, pid=pid, body=body
        )

    async def pre_search_kvants(
        self, token: str, pid: str | int | None, device: str, body: dict[str, Any]
    ) -> dict[str, Any]:
        """POST scheduler/v2/pre_search_kvants/ -> {count, duration, caption}."""
        return await self._request(
            "POST",
            "scheduler/v2/pre_search_kvants/",
            device=device,
            token=token,
            pid=pid,
            body=body,
        )

    async def search_kvants(
        self, token: str, pid: str | int | None, device: str, body: dict[str, Any]
    ) -> dict[str, Any]:
        """POST scheduler/v2/search_kvants/ -> свободные слоты."""
        return await self._request(
            "POST",
            "scheduler/v2/search_kvants/",
            device=device,
            token=token,
            pid=pid,
            body=body,
        )

    async def register_appointment(
        self, token: str, pid: str | int | None, device: str, body: dict[str, Any]
    ) -> dict[str, Any]:
        """POST scheduler/v2/register/ -> создаёт запись."""
        return await self._request(
            "POST", "scheduler/v2/register/", device=device, token=token, pid=pid, body=body
        )

    async def cancel_appointment(
        self, token: str, pid: str | int | None, device: str, record_id: str | int
    ) -> Any:
        """POST scheduler/cancel/ -> отменяет запись."""
        return await self._request(
            "POST",
            "scheduler/cancel/",
            device=device,
            token=token,
            pid=pid,
            body={"id": int(record_id)},
        )

    # ---------------------------------------------------------------- назначения

    async def prescriptions(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        scope: str = "active",
        *,
        search: str | None = None,
        months: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        path = "prescriptions/history/" if scope == "history" else "prescriptions/active/"
        result = await self._request(
            "GET", path, device=device, token=token, pid=pid,
            params={"pid": pid, "search": search, "months": months,
                    "limit": limit, "offset": offset},
        )
        return result if isinstance(result, dict) else {"prescriptions": result}

    async def prescription_months(
        self, token: str, pid: str | int | None, device: str
    ) -> list[str]:
        result = await self._request(
            "GET", "prescriptions/months/", device=device, token=token, pid=pid
        )
        months = result.get("months") if isinstance(result, dict) else result
        return [str(m) for m in months] if isinstance(months, list) else []

    async def prescription_reasons(
        self, token: str, pid: str | int | None, device: str
    ) -> dict[str, Any]:
        result = await self._request(
            "GET", "prescriptions/reason_cause/", device=device, token=token, pid=pid
        )
        return result if isinstance(result, dict) else {}

    # ---------------------------------------------------------------- документы

    async def documents(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        kind: str = "all",
        *,
        months: str | None = None,
    ) -> dict[str, Any]:
        path = DOC_VIEW_PATHS.get(kind, DOC_VIEW_PATHS["all"])
        result = await self._request(
            "GET", path, device=device, token=token, pid=pid,
            params={"pid": pid, "months": months},
        )
        return result if isinstance(result, dict) else {"documents": result}

    async def document_months(
        self, token: str, pid: str | int | None, device: str, kind: str = "all"
    ) -> list[str]:
        if kind == "all":
            path = "feedback/document/view/months/"
        else:
            path = f"feedback/document/view/{kind}/months/"
        result = await self._request("GET", path, device=device, token=token, pid=pid)
        months = result.get("months") if isinstance(result, dict) else result
        return [str(m) for m in months] if isinstance(months, list) else []

    async def document_types(
        self, token: str, pid: str | int | None, device: str
    ) -> list[str]:
        result = await self._request(
            "GET", "feedback/patient_document_types/", device=device, token=token, pid=pid
        )
        types = result.get("types") if isinstance(result, dict) else result
        return [str(x) for x in types] if isinstance(types, list) else []

    async def send_document(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        kind: str,
        document_id: int,
        email: str,
    ) -> Any:
        return await self._request(
            "POST", f"feedback/document/send/{kind}/{document_id}/",
            device=device, token=token, pid=pid, body={"email": email},
        )

    async def download(self, url: str) -> tuple[bytes, str]:
        """Скачивает файл по прямой ссылке (аватар, PDF) и возвращает (bytes, mime)."""
        try:
            resp = await self._http.get(url)
        except httpx.HTTPError as exc:
            raise ApiError(-1, f"Не удалось скачать {url}: {exc}") from exc
        if resp.status_code >= 400:
            raise ApiError(resp.status_code, f"HTTP {resp.status_code} при скачивании {url}")
        return resp.content, resp.headers.get("Content-Type", "application/octet-stream").split(";")[0]

    async def feedback_themes(
        self, token: str, pid: str | int | None, device: str
    ) -> list[dict[str, Any]]:
        """GET feedback/themes/ -> темы обращений в поддержку."""
        result = await self._request(
            "GET", "feedback/themes/", device=device, token=token, pid=pid
        )
        themes = result.get("themes") if isinstance(result, dict) else result
        return themes if isinstance(themes, list) else []

    async def send_support(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        theme_id: int,
        message: str,
    ) -> Any:
        """POST feedback/send/ -> обращение в поддержку."""
        return await self._request(
            "POST", "feedback/send/", device=device, token=token, pid=pid,
            body={"theme_id": int(theme_id), "message": message},
        )

    async def order_tax_deduction(
        self, token: str, pid: str | int | None, device: str, payload: dict[str, Any]
    ) -> Any:
        """POST feedback/document/send/tax_deduction/ -> заявка на справку для вычета."""
        return await self._request(
            "POST", "feedback/document/send/tax_deduction/",
            device=device, token=token, pid=pid, body=payload,
        )

    # ---------------------------------------------------------- электронная очередь

    async def eq_schedule(self, token: str, pid: str | int | None, device: str) -> dict[str, Any]:
        result = await self._request("GET", "eq/schedule", device=device, token=token, pid=pid)
        return result if isinstance(result, dict) else {}

    async def eq_family(self, token: str, pid: str | int | None, device: str) -> dict[str, Any]:
        result = await self._request(
            "GET", "eq/card/family/check", device=device, token=token, pid=pid
        )
        return result if isinstance(result, dict) else {}

    # ---------------------------------------------------------------- чат

    async def chats(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        *,
        type_chat_id: int = 0,
        top: int = 20,
        last_chat_id: int | None = None,
        last_message_dt: str | None = None,
    ) -> list[dict[str, Any]]:
        result = await self._request(
            "GET", "patient_chat/chat", device=device, token=token, pid=pid,
            params={"pid": pid, "type_chat_id": type_chat_id, "top": top,
                    "last_chat_id": last_chat_id, "last_message_dt": last_message_dt},
        )
        return result if isinstance(result, list) else (result.get("chats") or [])

    async def chat_messages(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        chat_id: int,
        *,
        top: int | None = None,
    ) -> Any:
        return await self._request(
            "GET", f"patient_chat/chat/{chat_id}/messages",
            device=device, token=token, pid=pid, params={"pid": pid, "top": top},
        )

    async def chat_members(
        self, token: str, pid: str | int | None, device: str, chat_id: int
    ) -> Any:
        return await self._request(
            "GET", f"patient_chat/chat/{chat_id}/members",
            device=device, token=token, pid=pid,
        )

    async def chat_badges(self, token: str, pid: str | int | None, device: str) -> Any:
        return await self._request(
            "GET", "patient_chat/chat/badges/check", device=device, token=token, pid=pid
        )

    async def chat_send(
        self,
        token: str,
        pid: str | int | None,
        device: str,
        chat_id: int,
        text: str,
        parent_id: str | None = None,
    ) -> Any:
        headers = self._headers(device, token, pid)
        files = {"message_text": (None, text)}
        if parent_id:
            files["parent_id"] = (None, str(parent_id))
        try:
            resp = await self._http.post(
                self.base_url + f"patient_chat/chat/{chat_id}/messages",
                headers=headers, files=files,
            )
        except httpx.HTTPError as exc:
            raise ApiError(-1, f"Сеть недоступна: {exc}") from exc
        envelope = resp.json()
        if envelope.get("error"):
            raise ApiError(int(envelope.get("error_code") or 0),
                           str(envelope.get("error_text") or ""), envelope.get("response"))
        return envelope.get("response")

    # ---------------------------------------------------------------- заявки СК

    async def sk_requests(self, token: str, pid: str | int | None, device: str) -> dict[str, Any]:
        result = await self._request(
            "GET", "sk_requests/requests", device=device, token=token, pid=pid,
            params={"pid": pid},
        )
        return result if isinstance(result, dict) else {}

    async def sk_states(self, token: str, pid: str | int | None, device: str) -> dict[str, Any]:
        result = await self._request(
            "GET", "sk_requests/states", device=device, token=token, pid=pid,
            params={"pid": pid},
        )
        return result if isinstance(result, dict) else {}

    # ---------------------------------------------------------------- витрина

    async def showcase_groups(self, token: str, pid: str | int | None, device: str) -> dict[str, Any]:
        result = await self._request("GET", "showcase/", device=device, token=token, pid=pid)
        return result if isinstance(result, dict) else {}

    async def showcase_services(
        self, token: str, pid: str | int | None, device: str, group_id: int
    ) -> dict[str, Any]:
        result = await self._request(
            "GET", "showcase/services/", device=device, token=token, pid=pid,
            params={"pid": pid, "group_id": group_id},
        )
        return result if isinstance(result, dict) else {}

    async def promotions(self, token: str, pid: str | int | None, device: str) -> dict[str, Any]:
        """GET showcase/actions/ -> {filters, actions} — акции сети."""
        result = await self._request("GET", "showcase/actions/", device=device, token=token, pid=pid)
        return result if isinstance(result, dict) else {}

    async def showcase_search(
        self, token: str, pid: str | int | None, device: str, query: str
    ) -> dict[str, Any]:
        result = await self._request(
            "GET", "showcase/search/", device=device, token=token, pid=pid,
            params={"pid": pid, "q": query},
        )
        return result if isinstance(result, dict) else {}

    # ---------------------------------------------------------------- счета

    async def receipts(self, token: str, pid: str | int | None, device: str) -> dict[str, Any]:
        result = await self._request(
            "GET", "services/receipt/v2/", device=device, token=token, pid=pid
        )
        return result if isinstance(result, dict) else {}

    async def receipt(
        self, token: str, pid: str | int | None, device: str, kind: str, receipt_id: int
    ) -> dict[str, Any]:
        path = f"services/receipt/get/{kind}/"
        result = await self._request(
            "GET", path, device=device, token=token, pid=pid,
            params={"pid": pid, "receipt_id": receipt_id},
        )
        return result if isinstance(result, dict) else {}
