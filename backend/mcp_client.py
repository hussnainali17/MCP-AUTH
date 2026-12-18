"""Authorization helper for the ShopDesk MCP server.

Validates the caller's MCP-audience token and enforces per-tool scopes
before calling `backend/store.py` directly. Tokens are never forwarded
to the FastAPI backend.
"""

from __future__ import annotations

import os

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError

from .auth import (
    AuthenticationError,
    AuthorizationError,
    TokenPrincipal,
    get_oauth_config,
    require_scope,
    validate_token,
)
from .mcp_oauth import OAuthFlowError, clear_session, ensure_valid_access_token


async def require_mcp_scope(scope: str) -> TokenPrincipal:
    """Resolve the caller's MCP-audience token, validate it, and enforce `scope`."""
    interactive = os.environ.get("MCP_INTERACTIVE_OAUTH", "1") == "1"
    from_interactive_session = False

    access_token = get_access_token()
    if access_token is not None and access_token.token:
        token = access_token.token
    else:
        env_token = os.environ.get("MCP_ACCESS_TOKEN", "").strip()
        if env_token:
            token = env_token
        else:
            from_interactive_session = True
            try:
                token = await ensure_valid_access_token(interactive=interactive)
            except OAuthFlowError as exc:
                raise ToolError(f"Unauthorized: {exc}") from None

    mcp_audience = get_oauth_config()["mcp_resource_url"]
    try:
        principal = validate_token(token, audiences=[mcp_audience])
    except AuthenticationError as exc:
        if from_interactive_session and interactive:
            clear_session()
            try:
                token = await ensure_valid_access_token(interactive=True)
                principal = validate_token(token, audiences=[mcp_audience])
            except (OAuthFlowError, AuthenticationError) as retry_exc:
                raise ToolError(f"Unauthorized: {retry_exc}") from None
        else:
            raise ToolError(f"Unauthorized: {exc}") from None

    try:
        require_scope(principal, scope)
    except AuthorizationError as exc:
        raise ToolError(f"Forbidden: {exc}") from None

    return principal
