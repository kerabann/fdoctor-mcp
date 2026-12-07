"""Read-only OAuth pilot for accessing appointments through a remote MCP client."""

from __future__ import annotations

import logging
import os
import re
import secrets
import time
from collections import deque
from dataclasses import dataclass
from html import escape
from typing import Any
from urllib.parse import parse_qs, urlsplit

import uvicorn
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .api import BASE_URL, ApiError, FdoctorClient

SCOPE = "appointments:read"
SESSION_TTL = 45 * 60
FLOW_TTL = 5 * 60
CODE_TTL = 60
MAX_ACTIVE = 256
PAGE_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": f"{PAGE_CSP}; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
}


@dataclass
class LoginRequest:
    client_id: str
    params: AuthorizationParams
    expires_at: float
    nonce: str


@dataclass
class ClinicSession:
    token: str
    patient_id: str | int
    device: str
    expires_at: int


class FdoctorOAuth:
    def __init__(self, origin: str, client: OAuthClientInformationFull) -> None:
        self.origin = origin
        self.resource = f"{origin}/mcp"
        self.client = client
        self.pending: dict[str, LoginRequest] = {}
        self.codes: dict[str, tuple[AuthorizationCode, ClinicSession]] = {}
        self.sessions: dict[str, tuple[AccessToken, ClinicSession]] = {}
        self.login_attempts: deque[float] = deque()

    def prune(self) -> None:
        now = time.time()
        self.pending = {key: value for key, value in self.pending.items() if value.expires_at > now}
        self.codes = {key: value for key, value in self.codes.items() if value[0].expires_at > now}
        self.sessions = {key: value for key, value in self.sessions.items() if value[1].expires_at > now}

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.client if client_id == self.client.client_id else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        raise NotImplementedError("Use the pre-registered OAuth client")

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self.prune()
        if params.resource not in (None, self.resource) or set(params.scopes or [SCOPE]) != {SCOPE}:
            raise AuthorizeError("invalid_request", "Invalid resource or scope")
        if len(self.pending) >= MAX_ACTIVE:
            raise AuthorizeError("temporarily_unavailable", "Retry later")
        flow = secrets.token_urlsafe(32)
        self.pending[flow] = LoginRequest(client.client_id or "", params, time.time() + FLOW_TTL,
                                          secrets.token_urlsafe(32))
        return f"{self.origin}/oauth/login/{flow}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str,
    ) -> AuthorizationCode | None:
        grant = self.codes.get(authorization_code)
        if grant and grant[0].client_id == client.client_id and grant[0].expires_at > time.time():
            return grant[0]
        return None

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        grant = self.codes.pop(authorization_code.code, None)
        if grant is None or grant[0].expires_at <= time.time() or grant[0].client_id != client.client_id:
            raise TokenError("invalid_grant", "Authorization expired; reconnect the plugin")
        session = grant[1]
        ttl = session.expires_at - int(time.time())
        self.prune()
        if ttl <= 0 or len(self.sessions) >= MAX_ACTIVE:
            raise TokenError("invalid_grant", "Please reconnect the plugin")
        token = secrets.token_urlsafe(32)
        access = AccessToken(token=token, client_id=grant[0].client_id, scopes=[SCOPE],
                             expires_at=session.expires_at, resource=self.resource)
        self.sessions[token] = (access, session)
        return OAuthToken(access_token=token, expires_in=ttl, scope=SCOPE)

    async def load_access_token(self, token: str) -> AccessToken | None:
        grant = self.sessions.get(token)
        return grant[0] if grant and grant[1].expires_at > time.time() else None

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> None:
        return None

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str],
    ) -> OAuthToken:
        raise TokenError("invalid_grant", "Please reconnect the plugin")

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        self.sessions.pop(token.token, None)

    def rate_limited(self) -> bool:
        now = time.monotonic()
        while self.login_attempts and self.login_attempts[0] < now - 60:
            self.login_attempts.popleft()
        if len(self.login_attempts) >= 12:
            return True
        self.login_attempts.append(now)
        return False

    def complete(self, login: LoginRequest, session: ClinicSession) -> str:
        params = login.params
        code = secrets.token_urlsafe(32)
        self.codes[code] = (AuthorizationCode(
            code=code, scopes=[SCOPE], expires_at=time.time() + CODE_TTL,
            client_id=login.client_id, code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=self.resource,
        ), session)
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state, iss=self.origin)


def error_page(message: str, status: int) -> HTMLResponse:
    return HTMLResponse(f'<!doctype html><html lang="ru"><meta charset="utf-8"><p>{escape(message)}</p>',
                        status_code=status, headers=PAGE_HEADERS)


async def read_credentials(request: Request) -> tuple[str, str]:
    if request.headers.get("content-type", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
        raise ValueError("Unexpected content type")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > 4096:
            raise ValueError("Request too large")
    fields = parse_qs(body.decode("utf-8"), max_num_fields=2, strict_parsing=True)
    [card] = fields["card"]
    [password] = fields["password"]
    card = card.strip()
    if not re.fullmatch(r"[A-Za-z0-9-]{1,32}", card) or not 1 <= len(password) <= 256:
        raise ValueError("Invalid credentials structure")
    return card, password


def build_server(origin: str, client: OAuthClientInformationFull, api: FdoctorClient) -> MCPServer:
    provider = FdoctorOAuth(origin, client)
    server = MCPServer(
        "fdoctor", instructions="Предстоящие записи привязанной карты «Семейного доктора».",
        auth=AuthSettings(
            issuer_url=origin, resource_server_url=provider.resource, validate_token_resource=True,
            required_scopes=[SCOPE],
            client_registration_options=ClientRegistrationOptions(valid_scopes=[SCOPE], default_scopes=[SCOPE]),
            revocation_options=RevocationOptions(enabled=True),
        ),
        auth_server_provider=provider,
    )

    @server.custom_route("/healthz", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @server.custom_route("/oauth/login/{flow}", methods=["GET", "POST"])
    async def login_form(request: Request) -> Response:
        provider.prune()
        flow = request.path_params["flow"]
        login = provider.pending.get(flow)
        if login is None:
            return error_page("Ссылка истекла. Подключите плагин заново в ChatGPT.", 400)
        secure_cookie = origin.startswith("https:")
        cookie_prefix = "__Secure-fdoctor" if secure_cookie else "fdoctor"
        cookie = f"{cookie_prefix}-{flow}"
        path = f"/oauth/login/{flow}"
        if request.method == "GET":
            callback = urlsplit(str(login.params.redirect_uri))
            callback_origin = f"{callback.scheme}://{callback.netloc}"
            form_headers = PAGE_HEADERS | {
                "Referrer-Policy": "same-origin",
                "Content-Security-Policy": f"{PAGE_CSP}; form-action 'self' {callback_origin}",
            }
            response = HTMLResponse(
                '<!doctype html><html lang="ru"><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<title>Подключить карту к fdoctor-mcp</title>'
                '<h1>Подключить карту к fdoctor-mcp</h1>'
                '<p>Этот сервис проверит учётную запись в «Семейном докторе» и разрешит ChatGPT читать предстоящие записи.</p>'
                '<form method="post"><p><label>Номер карты <input name="card" required maxlength="32" autocomplete="username"></label></p>'
                '<p><label>Пароль <input name="password" type="password" required maxlength="256" autocomplete="current-password"></label></p>'
                '<button>Войти и разрешить чтение записей</button></form>',
                headers=form_headers,
            )
            response.set_cookie(cookie, login.nonce, max_age=FLOW_TTL, secure=secure_cookie,
                                httponly=True, samesite="strict", path=path)
            return response
        request_origin = request.headers.get("origin")
        same_origin = request_origin == origin or (
            request_origin in (None, "null") and request.headers.get("sec-fetch-site") == "same-origin"
        )
        has_nonce = secrets.compare_digest(request.cookies.get(cookie, "").encode(), login.nonce.encode())
        if not same_origin or not has_nonce:
            return error_page("Откройте форму входа заново из ChatGPT.", 403)
        if provider.rate_limited() or len(provider.codes) >= MAX_ACTIVE:
            return error_page("Слишком много попыток. Попробуйте позже.", 429)
        try:
            card, password = await read_credentials(request)
        except (ValueError, KeyError):
            return error_page("Проверьте номер карты и пароль.", 400)
        if provider.pending.pop(flow, None) is not login:
            return error_page("Ссылка истекла. Подключите плагин заново в ChatGPT.", 400)
        device = secrets.token_hex(16)
        try:
            result = await api.login(card, password, device)
            pid = result["user"]["pid"]
            token = result["access_token"]
            if not isinstance(pid, (int, str)) or not pid or not isinstance(token, str) or not token:
                raise ValueError("Invalid upstream identity")
        except (ApiError, KeyError, TypeError, ValueError):
            return error_page("Вход не выполнен. Проверьте данные и подключите плагин заново.", 401)

        redirect = provider.complete(login, ClinicSession(token, pid, device, int(time.time()) + SESSION_TTL))
        response = RedirectResponse(redirect, status_code=303, headers=PAGE_HEADERS)
        response.delete_cookie(cookie, path=path, secure=secure_cookie, httponly=True, samesite="strict")
        return response

    @server.tool(
        description="Показывает предстоящие записи только на привязанной медицинской карте.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
    )
    async def list_active_appointments() -> dict[str, Any]:
        token = get_access_token()
        current = provider.sessions.get(token.token) if token else None
        if not current or current[1].expires_at <= time.time():
            raise ToolError("Подключите медицинскую карту заново в настройках плагина.")
        session = current[1]
        try:
            items = await api.active_appointments(session.token, session.patient_id, session.device)
        except ApiError as error:
            if error.is_token_error and token is not None:
                await provider.revoke_token(token)
                raise ToolError("Сессия кабинета истекла. Подключите карту заново.") from None
            raise ToolError("Не удалось получить записи из кабинета.") from None
        return {"count": len(items), "items": [
            {field: item[field] for field in ("id", "date", "duration", "due_date") if field in item}
            for item in items
        ]}

    return server


def main() -> None:
    origin = os.environ["FD_PUBLIC_ORIGIN"].rstrip("/")
    parsed = urlsplit(origin)
    if parsed.path or parsed.query or parsed.fragment or parsed.username or not parsed.hostname or (
        parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname == "127.0.0.1")
    ):
        raise ValueError("FD_PUBLIC_ORIGIN must be an HTTPS origin (HTTP only on loopback)")
    callbacks = os.environ["FD_OAUTH_REDIRECT_URIS"].split()
    if not callbacks or any(urlsplit(uri).scheme != "https" for uri in callbacks):
        raise ValueError("Set exact HTTPS callback URIs")
    client_secret = os.environ["FD_OAUTH_CLIENT_SECRET"]
    if len(client_secret) < 32 or not os.getenv("FD_API_SIGN_SECRET"):
        raise ValueError("Set the OAuth client secret and the upstream signing secret")
    client = OAuthClientInformationFull(
        client_id=os.environ["FD_OAUTH_CLIENT_ID"], client_secret=client_secret, redirect_uris=callbacks,
        token_endpoint_auth_method="client_secret_post", grant_types=["authorization_code"],
        response_types=["code"], scope=SCOPE,
    )
    logging.basicConfig(level=logging.WARNING)
    for name in ("httpx", "httpcore", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.WARNING)

    api = FdoctorClient(os.getenv("FD_API_BASE", BASE_URL))
    port = int(os.getenv("PORT", "8000"))
    server = build_server(origin, client, api)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[parsed.netloc, f"127.0.0.1:{port}", f"localhost:{port}"],
        allowed_origins=[origin],
    )
    host = os.getenv("HOST", "127.0.0.1")
    app = server.streamable_http_app(host=host, stateless_http=True, transport_security=security)
    uvicorn.run(app, host=host, port=port, access_log=False, log_level="warning", proxy_headers=False)


if __name__ == "__main__":
    main()
