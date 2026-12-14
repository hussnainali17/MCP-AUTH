"""Centralized HTTP client helper for the ShopDesk MCP server.

Forwards the caller's Bearer access token (from MCP HTTP AuthContext,
interactive local PKCE session, or optional MCP_ACCESS_TOKEN) to the FastAPI
backend so FastAPI remains the single source of truth for JWT validation,
authorization, business logic, and SQLite access.
"""

from __future__ import annotations

import os
from typing import Any

import httpx
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError

from .mcp_oauth import OAuthFlowError, clear_session, ensure_valid_access_token

DEFAULT_API_BASE_URL = "http://127.0.0.1:4000"
DEFAULT_TIMEOUT = 10.0

_transport_override: httpx.AsyncBaseTransport | None = None


def set_http_transport_override(transport: httpx.AsyncBaseTransport | None) -> None:
    """Allow tests to route backend HTTP calls through an in-process ASGI transport."""
    global _transport_override
    _transport_override = transport


def get_api_base_url() -> str:
    return os.environ.get("API_BASE_URL", DEFAULT_API_BASE_URL).rstrip("/")


async def resolve_bearer_token() -> tuple[str, str]:
    """Return (bearer_token, source) from HTTP AuthContext, MCP_ACCESS_TOKEN, or PKCE session."""
    access_token = get_access_token()
    if access_token is not None and access_token.token:
        return access_token.token, "http_context"

    env_token = os.environ.get("MCP_ACCESS_TOKEN", "").strip()
    if env_token:
        return env_token, "env"

    interactive = os.environ.get("MCP_INTERACTIVE_OAUTH", "1") == "1"
    try:
        token = await ensure_valid_access_token(interactive=interactive)
        return token, "interactive_session"
    except OAuthFlowError as exc:
        raise ToolError(f"Unauthorized: {exc}") from None


def _extract_error_message(response: httpx.Response) -> str:
    try:
        body = response.json()
        if isinstance(body, dict):
            msg = body.get("error") or body.get("detail")
            if isinstance(msg, str) and msg.strip():
                return msg.strip()
    except ValueError:
        pass
    text = response.text.strip()
    return text or f"Backend API request failed with status {response.status_code}"


async def _send(
    method: str,
    path: str,
    token: str,
    *,
    params: dict[str, Any] | None = None,
    json: dict[str, Any] | None = None,
) -> httpx.Response:
    base_url = get_api_base_url()
    clean_params = {k: v for k, v in (params or {}).items() if v is not None}

    client_kwargs: dict[str, Any] = {
        "base_url": base_url,
        "timeout": DEFAULT_TIMEOUT,
        "headers": {"Authorization": f"Bearer {token}"},
    }
    if _transport_override is not None:
        client_kwargs["transport"] = _transport_override

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            return await client.request(method, path, params=clean_params, json=json)
    except httpx.RequestError as exc:
        raise ToolError(f"Backend API unavailable at {base_url}: {exc}") from None


async def request_backend(
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json: dict[str, Any] | None = None,
) -> tuple[Any, httpx.Headers]:
    """Send an authenticated HTTP request to the FastAPI backend and map errors to ToolError."""
    token, source = await resolve_bearer_token()
    response = await _send(method, path, token, params=params, json=json)

    # If a cached interactive session token was rejected (e.g., revoked/expired), re-auth once.
    if response.status_code == 401 and source == "interactive_session":
        clear_session()
        if os.environ.get("MCP_INTERACTIVE_OAUTH", "1") == "1":
            try:
                token = await ensure_valid_access_token(interactive=True)
            except OAuthFlowError as exc:
                raise ToolError(f"Unauthorized: {exc}") from None
            response = await _send(method, path, token, params=params, json=json)

    if response.status_code == 401:
        raise ToolError(f"Unauthorized: {_extract_error_message(response)}")
    if response.status_code == 403:
        raise ToolError(f"Forbidden: {_extract_error_message(response)}")
    if response.status_code >= 400:
        raise ToolError(_extract_error_message(response))

    try:
        data = response.json()
    except ValueError:
        raise ToolError("Backend API returned an invalid JSON response.") from None

    return data, response.headers
