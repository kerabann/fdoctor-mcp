"""Integration test with an isolated upstream and two generated identities."""

import asyncio
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

CALLBACK = "https://oauth-client.example.com/callback"
PILOT_SCOPE = "appointments:read"
READ_SCOPE = "fdoctor:read"
WRITE_SCOPE = "fdoctor:write"
WRITES = {"book_appointment", "cancel_appointment", "send_document_email", "order_tax_deduction",
          "send_support_message", "send_chat_message"}
DISPATCHES = []
CLIENT_ID = "fixture-oauth-client"
CLIENT_SECRET = secrets.token_urlsafe(32)
CARDS = {f"TEST-{pid}": (secrets.token_urlsafe(18), pid) for pid in (101, 202)}


class ClinicAPI(BaseHTTPRequestHandler):
    def respond(self, data=None, error=False):
        body = json.dumps({"response": data, "error": error, "error_code": 10}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.startswith("/feedback/document/send/"):
            pid = int(self.headers["pid"])
            assert self.headers["AccessToken"] == f"fixture-{pid}"
            assert self.path == f"/feedback/document/send/analyses_results/{pid}/"
            DISPATCHES.append((pid, body["email"]))
            self.respond({})
            return
        assert self.path == "/auth/sign_in-card/"
        account = CARDS.get(body["card_number"])
        if account and secrets.compare_digest(account[0], body["code"]):
            self.respond({"user": {"pid": account[1]}, "access_token": f"fixture-{account[1]}"})
        else:
            self.respond(error=True)

    def do_GET(self):
        pid = int(self.headers["pid"])
        assert self.headers["AccessToken"] == f"fixture-{pid}"
        if self.path == f"/profile/?pid={pid}":
            self.respond({"user":{"pid": pid}})
            return
        assert self.path == f"/scheduler/records/active/?pid={pid}"
        self.respond({"records": [{"id": f"record-{pid}", "date": "2099-01-01"}]})

    def log_message(self, *_):
        pass


def authorize(origin, card, password, *, scopes=PILOT_SCOPE, wrong_password=False, opaque_origin=False):
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    with httpx.Client(base_url=origin) as client:
        params = {
            "client_id": CLIENT_ID, "response_type": "code", "state": state,
            "redirect_uri": CALLBACK, "code_challenge": challenge, "code_challenge_method": "S256",
            "scope": scopes, "resource": f"{origin}/mcp",
        }
        denied = client.get("/authorize", params=params | {"redirect_uri": "https://invalid.example.com/callback"})
        assert denied.status_code == 400
        login = client.get("/authorize", params=params)
        assert login.status_code == 302, login.text
        login_url = login.headers["location"]
        credentials = {"card": card, "password": password}
        same_origin = {"Origin": origin, "Sec-Fetch-Site": "same-origin"}
        assert client.post(login_url, headers=same_origin, data=credentials).status_code == 403
        form = client.get(login_url)
        assert form.status_code == 200
        assert form.headers["Referrer-Policy"] == "same-origin"
        assert "form-action 'self' https://oauth-client.example.com" in form.headers["Content-Security-Policy"]
        assert form.headers["Set-Cookie"].startswith("fdoctor-")
        for invalid_headers in (
            {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
            {"Origin": "https://unrelated.example.com", "Sec-Fetch-Site": "same-origin"},
            {"Origin": "null"},
        ):
            assert client.post(login_url, headers=invalid_headers, data=credentials).status_code == 403
        browser_headers = same_origin | {"Origin": "null"} if opaque_origin else same_origin
        redirect = client.post(login_url, headers=browser_headers, data=credentials)
        if wrong_password:
            assert redirect.status_code == 401
            assert "location" not in redirect.headers
            return None
        assert redirect.status_code == 303, redirect.text
        destination = urlsplit(redirect.headers["location"])
        assert f"{destination.scheme}://{destination.netloc}{destination.path}" == CALLBACK
        parameters = parse_qs(destination.query)
        assert parameters["state"] == [state] and "access_token" not in parameters
        form = {
            "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "redirect_uri": CALLBACK,
            "grant_type": "authorization_code", "code": parameters["code"][0],
            "code_verifier": verifier, "resource": f"{origin}/mcp",
        }
        assert client.post("/token", data=form | {"code_verifier": secrets.token_urlsafe(64)}).status_code == 400
        token = client.post("/token", data=form)
        assert token.status_code == 200
        assert client.post("/token", data=form).status_code == 400
        assert set(token.json()["scope"].split()) == set(scopes.split())
        return token.json()["access_token"]


def check_scope(result, scope):
    assert result.is_error
    challenge = result.meta["mcp/www_authenticate"][0]
    assert f'scope="{scope}"' in challenge


async def check_tools(origin, token, pid, *, read=False, write=False):
    headers = {"Authorization": f"Bearer {token}", "X-Fdoctor-Card-Number": f"TEST-{303-pid}"}
    async with httpx2.AsyncClient(headers=headers) as client:
        async with streamable_http_client(f"{origin}/mcp", http_client=client) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                assert len(tools) == 34
                assert {tool.name for tool in tools if not tool.annotations.read_only_hint} == WRITES
                for tool in tools:
                    scope = WRITE_SCOPE if tool.name in WRITES else READ_SCOPE
                    assert tool.meta["securitySchemes"] == [{"type": "oauth2", "scopes": [scope]}]

                result = await session.call_tool("list_active_appointments", {})
                assert not result.is_error
                assert [item["id"] for item in result.structured_content["items"]] == [f"record-{pid}"]
                profile = await session.call_tool("get_user_info", {})
                if read:
                    assert profile.structured_content["pid"] == pid
                else:
                    check_scope(profile, READ_SCOPE)

                email_args = {"kind": "analyses_results", "document_id": pid,
                              "email": "fixture@example.test", "confirm": True}
                if write:
                    for name in WRITES:
                        result = await session.call_tool(name, {} if name != "send_document_email"
                                                         else email_args | {"confirm": False})
                        assert result.is_error and "confirm=true" in result.content[0].text
                    dispatched = await session.call_tool("send_document_email", email_args)
                    assert dispatched.structured_content["sent"] is True
                else:
                    check_scope(await session.call_tool("send_document_email", email_args), WRITE_SCOPE)


def check(origin):
    with httpx.Client(base_url=origin) as client:
        assert client.post("/mcp").status_code == 401
        resource = client.get("/.well-known/oauth-protected-resource/mcp").json()
        assert resource["authorization_servers"] == [origin]
        metadata = client.get("/.well-known/oauth-authorization-server").json()
        assert "S256" in metadata["code_challenge_methods_supported"]
        assert {PILOT_SCOPE, READ_SCOPE, WRITE_SCOPE} <= set(metadata["scopes_supported"])
    authorize(origin, "TEST-101", secrets.token_urlsafe(18), wrong_password=True)
    legacy = authorize(origin, "TEST-101", CARDS["TEST-101"][0])
    asyncio.run(check_tools(origin, legacy, 101))
    for card, (password, pid) in CARDS.items():
        scopes = READ_SCOPE if pid == 101 else f"{READ_SCOPE} {WRITE_SCOPE}"
        token = authorize(origin, card, password, scopes=scopes, opaque_origin=pid == 202)
        asyncio.run(check_tools(origin, token, pid, read=True, write=pid == 202))
    assert DISPATCHES == [(202, "fixture@example.test")]
    print("OAuth, 34 tool descriptions, scope enforcement, confirmations and two isolated accounts: OK")


async def check_header_mode(origin):
    password, pid = CARDS["TEST-101"]
    headers = {"X-Fdoctor-Card-Number": "TEST-101", "X-Fdoctor-Password": password}
    async with httpx2.AsyncClient(headers=headers) as client:
        async with streamable_http_client(f"{origin}/mcp", http_client=client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                assert len((await session.list_tools()).tools) == 34
                result = await session.call_tool("get_user_info", {})
                assert result.structured_content["pid"] == pid
    print("Header mode startup, 34 tools and authenticated profile: OK")


def run_server(module, config, check_running):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    env = os.environ | config | {"FD_PUBLIC_ORIGIN": origin, "HOST": "127.0.0.1", "PORT": str(port)}
    process = subprocess.Popen([sys.executable, "-m", module], env=env)
    try:
        for _ in range(60):
            try:
                if httpx.get(f"{origin}/healthz", timeout=0.3).status_code == 200:
                    break
            except httpx.TransportError:
                if process.poll() is not None:
                    raise RuntimeError(f"{module} could not start") from None
                time.sleep(0.1)
        else:
            raise RuntimeError(f"{module} is unavailable")
        check_running(origin)
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=10)


def main():
    with ThreadingHTTPServer(("127.0.0.1", 0), ClinicAPI) as fixture, tempfile.TemporaryDirectory() as data:
        threading.Thread(target=fixture.serve_forever, daemon=True).start()
        config = {
            "FD_OAUTH_CLIENT_ID": CLIENT_ID, "FD_OAUTH_CLIENT_SECRET": CLIENT_SECRET,
            "FD_OAUTH_REDIRECT_URIS": CALLBACK, "FD_API_BASE": f"http://127.0.0.1:{fixture.server_port}/",
            "FD_API_SIGN_SECRET": secrets.token_urlsafe(32), "FDATA_DIR": data, "LOG_LEVEL": "WARNING",
        }
        try:
            run_server("fdoctor_mcp.oauth", config, check)
            run_server("fdoctor_mcp.server", config, lambda origin: asyncio.run(check_header_mode(origin)))
        finally:
            fixture.shutdown()


if __name__ == "__main__":
    main()
