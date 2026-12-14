"""Interactive OAuth 2.0 Authorization Code + PKCE (S256) flow for local MCP stdio clients.

Replaces manual MCP_ACCESS_TOKEN pasting with browser-based Keycloak login:
  1. Generates a CSPRNG PKCE code_verifier, S256 code_challenge, and CSRF state.
  2. Starts an ephemeral loopback HTTP callback server on 127.0.0.1:<port>.
  3. Opens the user's browser to Keycloak's authorization endpoint.
  4. Exchanges the authorization code + code_verifier at Keycloak's token endpoint.
  5. Stores access_token / refresh_token / id_token locally, handles refresh on expiry,
     and supports explicit logout + user switching without touching config files.

Tokens are never logged or included in error messages.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import logging
import os
import secrets
import threading
import time
import webbrowser
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
import jwt

from .auth import ALL_SCOPES, get_oauth_config

log = logging.getLogger("shopdesk.mcp_oauth")

DEFAULT_SESSION_FILE = Path(__file__).parent / "data" / "mcp_session.json"
DEFAULT_MCP_CLIENT_ID = "shopdesk-mcp"
LOGIN_TIMEOUT_SECONDS = 180
EXPIRY_SKEW_SECONDS = 15

BrowserOpener = Callable[[str], bool]


class OAuthFlowError(Exception):
    """Raised when interactive OAuth login, refresh, or logout fails."""


@dataclass
class OAuthSession:
    access_token: str
    refresh_token: str | None = None
    id_token: str | None = None
    expires_at: int | None = None
    scope: str = ""
    username: str = ""
    roles: list[str] | None = None

    def is_expired(self, skew: int = EXPIRY_SKEW_SECONDS) -> bool:
        if self.expires_at is None:
            return False
        return time.time() >= (self.expires_at - skew)


def get_mcp_oauth_client_id() -> str:
    return os.environ.get("MCP_OAUTH_CLIENT_ID", DEFAULT_MCP_CLIENT_ID)


def get_session_file() -> Path:
    return Path(os.environ.get("MCP_SESSION_FILE") or DEFAULT_SESSION_FILE)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_pkce_pair() -> tuple[str, str]:
    """Generate a high-entropy PKCE (code_verifier, S256 code_challenge) pair."""
    verifier = _b64url(secrets.token_bytes(48))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _decode_unverified_identity(access_token: str) -> tuple[str, list[str], int | None]:
    """Extract display-only metadata (username, roles, exp) from a token just received from IdP."""
    try:
        claims = jwt.decode(access_token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return "", [], None
    username = str(claims.get("preferred_username") or claims.get("sub") or claims.get("azp") or "")
    roles: list[str] = []
    realm_access = claims.get("realm_access")
    if isinstance(realm_access, dict):
        roles = [str(r) for r in realm_access.get("roles", []) if isinstance(r, str)]
    exp = claims.get("exp")
    return username, roles, int(exp) if isinstance(exp, (int, float)) else None


def load_session() -> OAuthSession | None:
    path = get_session_file()
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not raw.get("access_token"):
            return None
        return OAuthSession(
            access_token=str(raw["access_token"]),
            refresh_token=raw.get("refresh_token"),
            id_token=raw.get("id_token"),
            expires_at=raw.get("expires_at"),
            scope=str(raw.get("scope") or ""),
            username=str(raw.get("username") or ""),
            roles=list(raw.get("roles") or []),
        )
    except Exception:
        return None


def save_session(session: OAuthSession) -> None:
    path = get_session_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(session), indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def clear_session() -> None:
    path = get_session_file()
    try:
        if path.exists():
            path.unlink()
    except OSError as exc:
        log.warning("Could not remove OAuth session file: %s", exc)


def _build_session_from_token_response(data: dict[str, Any], previous_refresh: str | None = None) -> OAuthSession:
    access_token = data.get("access_token")
    if not access_token:
        raise OAuthFlowError("Identity provider response did not include an access_token.")

    username, roles, jwt_exp = _decode_unverified_identity(access_token)
    expires_in = data.get("expires_in")
    expires_at = jwt_exp or (int(time.time()) + int(expires_in) if isinstance(expires_in, (int, float)) else None)
    return OAuthSession(
        access_token=access_token,
        refresh_token=data.get("refresh_token") or previous_refresh,
        id_token=data.get("id_token"),
        expires_at=expires_at,
        scope=str(data.get("scope") or ""),
        username=username,
        roles=roles,
    )


def _start_callback_server(expected_state: str) -> tuple[HTTPServer, dict[str, Any], threading.Event]:
    result: dict[str, Any] = {}
    done = threading.Event()

    class CallbackHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return

            qs = parse_qs(parsed.query)
            err = qs.get("error", [None])[0]
            err_desc = qs.get("error_description", [None])[0]
            state = qs.get("state", [None])[0]
            code = qs.get("code", [None])[0]

            if err:
                result["error"] = f"{err}: {err_desc}" if err_desc else err
                body = f"<h2>Authentication failed</h2><p>{html.escape(result['error'])}</p><p>You may close this window.</p>"
                status = 400
            elif state != expected_state or not code:
                result["error"] = "Invalid OAuth state or missing authorization code."
                body = "<h2>Authentication failed</h2><p>Invalid state or missing code.</p>"
                status = 400
            else:
                result["code"] = code
                body = (
                    "<h2>ShopDesk Authentication Complete</h2>"
                    "<p>You are signed in. You may close this browser tab and return to Claude.</p>"
                )
                status = 200

            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            done.set()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Never log HTTP query strings (which contain auth codes) to stdout/stderr.

    server = HTTPServer(("127.0.0.1", 0), CallbackHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, result, done


def perform_interactive_login(
    *,
    force_login: bool = False,
    browser_opener: BrowserOpener | None = None,
    timeout_seconds: int = LOGIN_TIMEOUT_SECONDS,
) -> OAuthSession:
    """Run OAuth 2.0 Authorization Code + PKCE (S256) in the user's browser."""
    cfg = get_oauth_config()
    client_id = get_mcp_oauth_client_id()
    verifier, challenge = generate_pkce_pair()
    state = _b64url(secrets.token_bytes(24))

    server, result, done = _start_callback_server(state)
    try:
        port = server.server_address[1]
        redirect_uri = f"http://127.0.0.1:{port}/callback"
        scopes = " ".join(["openid", "profile", "roles", *sorted(ALL_SCOPES)])
        params: dict[str, str] = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
        if force_login:
            params["prompt"] = "login"

        auth_url = f"{cfg['authorization_endpoint']}?{urlencode(params)}"
        opener = browser_opener or webbrowser.open
        opened = opener(auth_url)
        if not opened:
            log.info("Open this URL in your browser to sign in: %s", auth_url)

        if not done.wait(timeout=timeout_seconds):
            raise OAuthFlowError("OAuth login timed out waiting for browser callback.")
        if "error" in result:
            raise OAuthFlowError(str(result["error"]))

        code = str(result["code"])
        token_resp = httpx.post(
            cfg["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
            timeout=10.0,
        )
        if token_resp.status_code >= 400:
            err_body = token_resp.json() if token_resp.headers.get("content-type", "").startswith("application/json") else {}
            msg = err_body.get("error_description") or err_body.get("error") or f"HTTP {token_resp.status_code}"
            raise OAuthFlowError(f"OAuth token exchange failed: {msg}")

        session = _build_session_from_token_response(token_resp.json())
        save_session(session)
        log.info("Interactive Keycloak PKCE login succeeded for user=%r", session.username or "unknown")
        return session
    finally:
        server.shutdown()
        server.server_close()


def refresh_oauth_session(session: OAuthSession) -> OAuthSession | None:
    """Attempt to refresh an expired access token using refresh_token; return None on failure."""
    if not session.refresh_token:
        return None
    cfg = get_oauth_config()
    client_id = get_mcp_oauth_client_id()
    try:
        resp = httpx.post(
            cfg["token_endpoint"],
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": session.refresh_token,
            },
            timeout=10.0,
        )
    except httpx.RequestError as exc:
        log.warning("OAuth token refresh request failed: %s", exc)
        return None

    if resp.status_code >= 400:
        log.info("OAuth refresh token rejected/expired (status=%s); re-login required.", resp.status_code)
        return None

    refreshed = _build_session_from_token_response(resp.json(), previous_refresh=session.refresh_token)
    save_session(refreshed)
    log.info("Refreshed OAuth access token for user=%r", refreshed.username or "unknown")
    return refreshed


def logout_oauth_session() -> str:
    """End the Keycloak session (best-effort) and clear the local token store."""
    session = load_session()
    prev_user = session.username if session else ""
    if session and session.refresh_token:
        cfg = get_oauth_config()
        try:
            httpx.post(
                cfg["logout_endpoint"],
                data={
                    "client_id": get_mcp_oauth_client_id(),
                    "refresh_token": session.refresh_token,
                },
                timeout=5.0,
            )
        except httpx.RequestError:
            pass
    clear_session()
    log.info("Logged out MCP OAuth session (user=%r)", prev_user or "none")
    return prev_user


_auth_lock = threading.Lock()


def ensure_valid_access_token_sync(*, interactive: bool = True) -> str:
    """Return a valid access token from the local session, refreshing or logging in if needed."""
    with _auth_lock:
        session = load_session()
        if session is not None and not session.is_expired():
            return session.access_token

        if session is not None and session.is_expired():
            refreshed = refresh_oauth_session(session)
            if refreshed is not None:
                return refreshed.access_token
            clear_session()

        if not interactive:
            raise OAuthFlowError("Not authenticated. Run auth_login to sign in with Keycloak.")

        new_session = perform_interactive_login(force_login=False)
        return new_session.access_token


async def ensure_valid_access_token(*, interactive: bool = True) -> str:
    """Async wrapper around ensure_valid_access_token_sync so the event loop stays responsive."""
    return await asyncio.to_thread(ensure_valid_access_token_sync, interactive=interactive)
