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
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

CALLBACK = "https://oauth-client.example.com/callback"
SCOPE = "appointments:read"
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
        assert self.path == "/auth/sign_in-card/"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        account = CARDS.get(body["card_number"])
        if account and secrets.compare_digest(account[0], body["code"]):
            self.respond({"user": {"pid": account[1]}, "access_token": f"fixture-{account[1]}"})
        else:
            self.respond(error=True)

    def do_GET(self):
        pid = int(self.headers["pid"])
        assert self.path == f"/scheduler/records/active/?pid={pid}"
        assert self.headers["AccessToken"] == f"fixture-{pid}"
        self.respond({"records": [{"id": f"record-{pid}", "date": "2099-01-01"}]})

    def log_message(self, *_):
        pass


def authorize(origin, card, password, *, wrong_password=False, opaque_origin=False):
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    with httpx.Client(base_url=origin) as client:
        params = {
            "client_id": CLIENT_ID, "response_type": "code", "state": state,
            "redirect_uri": CALLBACK, "code_challenge": challenge, "code_challenge_method": "S256",
            "scope": SCOPE, "resource": f"{origin}/mcp",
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
        assert token.status_code == 200, token.text
        assert client.post("/token", data=form).status_code == 400
        return token.json()["access_token"]


async def appointments(origin, token, pid):
    headers = {"Authorization": f"Bearer {token}", "X-Fdoctor-Card-Number": f"TEST-{303-pid}"}
    async with httpx2.AsyncClient(headers=headers) as client:
        async with streamable_http_client(f"{origin}/mcp", http_client=client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                assert [tool.name for tool in (await session.list_tools()).tools] == ["list_active_appointments"]
                result = await session.call_tool("list_active_appointments", {})
                assert not result.is_error, result
                assert [item["id"] for item in result.structured_content["items"]] == [f"record-{pid}"]


def check(origin):
    with httpx.Client(base_url=origin) as client:
        assert client.post("/mcp").status_code == 401
        resource = client.get("/.well-known/oauth-protected-resource/mcp").json()
        assert resource["authorization_servers"] == [origin]
        metadata = client.get("/.well-known/oauth-authorization-server").json()
        assert "S256" in metadata["code_challenge_methods_supported"]
    authorize(origin, "TEST-101", secrets.token_urlsafe(18), wrong_password=True)
    for card, (password, pid) in CARDS.items():
        token = authorize(origin, card, password, opaque_origin=pid == 202)
        asyncio.run(appointments(origin, token, pid))
    print("OAuth discovery, exact callback, login CSRF, password validation, PKCE, single-use code, authenticated MCP, two isolated accounts: OK")


def main():
    with ThreadingHTTPServer(("127.0.0.1", 0), ClinicAPI) as fixture:
        threading.Thread(target=fixture.serve_forever, daemon=True).start()
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            origin = f"http://127.0.0.1:{port}"
            env = os.environ | {
                "FD_PUBLIC_ORIGIN": origin, "FD_OAUTH_CLIENT_ID": CLIENT_ID,
                "FD_OAUTH_CLIENT_SECRET": CLIENT_SECRET, "FD_OAUTH_REDIRECT_URIS": CALLBACK,
                "FD_API_BASE": f"http://127.0.0.1:{fixture.server_port}/",
                "FD_API_SIGN_SECRET": secrets.token_urlsafe(32), "HOST": "127.0.0.1", "PORT": str(port),
            }
            process = subprocess.Popen([sys.executable, "-m", "fdoctor_mcp.oauth"], env=env)
            try:
                for _ in range(60):
                    try:
                        if httpx.get(f"{origin}/healthz", timeout=0.3).status_code == 200:
                            break
                    except httpx.TransportError:
                        if process.poll() is not None:
                            raise RuntimeError("Pilot server could not start") from None
                        time.sleep(0.1)
                else:
                    raise RuntimeError("Pilot server unavailable")
                check(origin)
            finally:
                process.terminate()
                process.wait(timeout=10)
        finally:
            fixture.shutdown()


if __name__ == "__main__":
    main()
