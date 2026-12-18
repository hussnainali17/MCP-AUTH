"""OAuth 2.1 JWT validation and scope-based authorization, shared by REST API and MCP server.

Replaces static API keys (EDITOR_KEY / ADMIN_KEY) with Keycloak OAuth 2.1
Authorization Code + PKCE access tokens (RS256 JWTs) and RBAC/scope checks:
    - products:read
    - products:create
    - products:update
    - products:delete
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx
import json
import jwt
from jwt import PyJWKSet
from mcp.server.auth.provider import AccessToken, TokenVerifier

log = logging.getLogger("shopdesk.auth")

SCOPE_READ = "products:read"
SCOPE_CREATE = "products:create"
SCOPE_UPDATE = "products:update"
SCOPE_DELETE = "products:delete"

ALL_SCOPES: frozenset[str] = frozenset({
    SCOPE_READ,
    SCOPE_CREATE,
    SCOPE_UPDATE,
    SCOPE_DELETE,
})

ROLE_SCOPE_MAP: dict[str, set[str]] = {
    "reader": {SCOPE_READ},
    "editor": {SCOPE_READ, SCOPE_CREATE, SCOPE_UPDATE},
    "admin": set(ALL_SCOPES),
}

DEFAULT_ISSUER = "http://localhost:8080/realms/shopdesk"
DEFAULT_AUDIENCE = "shopdesk-api"
DEFAULT_CLIENT_ID = "shopdesk-web"
JWKS_CACHE_TTL = 300.0


class AuthenticationError(Exception):
    """Token is missing, malformed, expired, or fails signature/issuer/audience checks (HTTP 401)."""


class AuthorizationError(Exception):
    """Token is valid, but lacks the required scope/permission (HTTP 403)."""


@dataclass(frozen=True)
class TokenPrincipal:
    """Verified caller identity and granted scopes extracted from an access token."""

    sub: str
    username: str
    scopes: frozenset[str]
    roles: frozenset[str]
    client_id: str
    expires_at: int | None
    issuer: str
    auth_method: str = "oauth2"


def get_oauth_config() -> dict[str, Any]:
    """Read OAuth/Keycloak configuration from environment variables."""
    issuer = os.environ.get("OAUTH_ISSUER", DEFAULT_ISSUER).rstrip("/")
    jwks_url = os.environ.get("OAUTH_JWKS_URL") or f"{issuer}/protocol/openid-connect/certs"
    audience_raw = os.environ.get("OAUTH_AUDIENCE", DEFAULT_AUDIENCE)
    audiences = [a.strip() for a in audience_raw.split(",") if a.strip()]
    mcp_resource_url = os.environ.get("MCP_RESOURCE_URL", "http://127.0.0.1:8000/mcp")
    client_id = os.environ.get("OAUTH_CLIENT_ID", DEFAULT_CLIENT_ID)
    public_issuer = os.environ.get("OAUTH_PUBLIC_ISSUER", issuer).rstrip("/")
    return {
        "issuer": issuer,
        "public_issuer": public_issuer,
        "jwks_url": jwks_url,
        "audiences": audiences,
        "mcp_resource_url": mcp_resource_url,
        "client_id": client_id,
        "authorization_endpoint": f"{public_issuer}/protocol/openid-connect/auth",
        "token_endpoint": f"{public_issuer}/protocol/openid-connect/token",
        "logout_endpoint": f"{public_issuer}/protocol/openid-connect/logout",
        "scopes_supported": sorted(ALL_SCOPES),
    }


class _JWKSCache:
    """Thread-safe JWKS cache with TTL and key-rotation refresh."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, PyJWKSet]] = {}
        self._overrides: dict[str, PyJWKSet] = {}

    def set_override(self, jwks_url: str, jwks_data: dict[str, Any] | None) -> None:
        with self._lock:
            if jwks_data is None:
                self._overrides.pop(jwks_url, None)
            else:
                self._overrides[jwks_url] = PyJWKSet.from_dict(jwks_data)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
            self._overrides.clear()

    def get_signing_key(self, jwks_url: str, kid: str | None) -> Any:
        inline_jwks = os.environ.get("OAUTH_JWKS_JSON")
        if inline_jwks and jwks_url != "internal://wag-demo-jwks":
            return self._pick_key(PyJWKSet.from_dict(json.loads(inline_jwks)), kid)

        with self._lock:
            if jwks_url in self._overrides:
                jwk_set = self._overrides[jwks_url]
                return self._pick_key(jwk_set, kid)

            cached = self._cache.get(jwks_url)
            now = time.monotonic()
            if cached and (now - cached[0]) < JWKS_CACHE_TTL:
                try:
                    return self._pick_key(cached[1], kid)
                except AuthenticationError:
                    pass  # Key may have rotated; fall through to refresh.

        jwk_set = self._fetch_jwks(jwks_url)
        with self._lock:
            self._cache[jwks_url] = (time.monotonic(), jwk_set)
        return self._pick_key(jwk_set, kid)

    @staticmethod
    def _fetch_jwks(jwks_url: str) -> PyJWKSet:
        try:
            resp = httpx.get(jwks_url, timeout=5.0)
            resp.raise_for_status()
            return PyJWKSet.from_dict(resp.json())
        except Exception as exc:
            log.warning("Failed to fetch JWKS from %s: %s", jwks_url, exc)
            raise AuthenticationError("Unable to verify token signing keys with identity provider.") from exc

    @staticmethod
    def _pick_key(jwk_set: PyJWKSet, kid: str | None) -> Any:
        keys = jwk_set.keys
        if not keys:
            raise AuthenticationError("No signing keys available in JWKS.")
        if kid:
            for k in keys:
                if k.key_id == kid:
                    return k.key
            raise AuthenticationError("Token signing key (kid) not recognized.")
        if len(keys) == 1:
            return keys[0].key
        raise AuthenticationError("Token header is missing 'kid'.")


_jwks_cache = _JWKSCache()


def set_jwks_override(jwks_data: dict[str, Any] | None, jwks_url: str | None = None) -> None:
    """Register an in-memory JWKS for tests or local demos (pass None to clear)."""
    target_url = jwks_url or get_oauth_config()["jwks_url"]
    _jwks_cache.set_override(target_url, jwks_data)


def clear_jwks_cache() -> None:
    _jwks_cache.clear()


def extract_scopes_and_roles(claims: dict[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    """Derive effective product scopes from OAuth `scope` claim and Keycloak `realm_access.roles`.

    - Direct `products:*` scopes in the `scope` claim are recognized.
    - Keycloak realm roles (`reader`, `editor`, `admin`) and resource roles map to `products:*` scopes.
    - When both roles and explicit `products:*` scopes are present, the intersection is used
      so a client requesting narrower scopes respects least privilege.
    """
    raw_scope = claims.get("scope", "")
    token_scopes = {s for s in raw_scope.split() if s in ALL_SCOPES} if isinstance(raw_scope, str) else set()

    roles: set[str] = set()
    realm_access = claims.get("realm_access")
    if isinstance(realm_access, dict):
        roles.update(r for r in realm_access.get("roles", []) if isinstance(r, str))
    resource_access = claims.get("resource_access")
    if isinstance(resource_access, dict):
        for entry in resource_access.values():
            if isinstance(entry, dict):
                roles.update(r for r in entry.get("roles", []) if isinstance(r, str))

    role_scopes: set[str] = set()
    for role in roles:
        if role in ROLE_SCOPE_MAP:
            role_scopes.update(ROLE_SCOPE_MAP[role])
        elif role in ALL_SCOPES:
            role_scopes.add(role)

    if role_scopes and token_scopes:
        effective = role_scopes & token_scopes
    elif role_scopes:
        effective = role_scopes
    else:
        effective = token_scopes

    return frozenset(effective), frozenset(roles)


def validate_token(token: str, *, audiences: list[str] | tuple[str, ...] | None = None) -> TokenPrincipal:
    """Validate an RS256 OAuth 2.1 / OIDC JWT access token (signature, issuer, audience, expiry)."""
    if not token or not token.strip():
        raise AuthenticationError("Missing bearer token.")

    try:
        header = jwt.get_unverified_header(token)
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise AuthenticationError(f"Malformed access token: {exc}") from exc

    alg = header.get("alg")
    if alg != "RS256":
        raise AuthenticationError("Unsupported token algorithm; expected RS256.")

    cfg = get_oauth_config()
    allowed_issuers = [cfg["issuer"]]
    if cfg["public_issuer"] != cfg["issuer"]:
        allowed_issuers.append(cfg["public_issuer"])

    # Allow locally-issued WAG-inspired PoC tokens when enabled (default enabled for local PoC).
    wag_issuer = os.environ.get("WAG_ISSUER", "urn:shopdesk:wag-demo")
    wag_jwks_url = "internal://wag-demo-jwks"
    token_iss = unverified.get("iss")

    if token_iss == wag_issuer and os.environ.get("ENABLE_WAG_DEMO", "1") == "1":
        jwks_url = wag_jwks_url
        expected_issuer: str | list[str] = wag_issuer
        auth_method = "wag-demo-jwt-bearer"
    else:
        jwks_url = cfg["jwks_url"]
        expected_issuer = allowed_issuers
        auth_method = "oauth2-pkce"

    expected_audiences = list(audiences) if audiences is not None else cfg["audiences"]
    signing_key = _jwks_cache.get_signing_key(jwks_url, header.get("kid"))

    try:
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=expected_audiences,
            issuer=expected_issuer,
            options={"require": ["exp", "iss"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Access token has expired.") from exc
    except jwt.InvalidAudienceError as exc:
        raise AuthenticationError("Access token audience is invalid.") from exc
    except jwt.InvalidIssuerError as exc:
        raise AuthenticationError("Access token issuer is invalid.") from exc
    except jwt.InvalidSignatureError as exc:
        raise AuthenticationError("Access token signature is invalid.") from exc
    except jwt.PyJWTError as exc:
        raise AuthenticationError(f"Invalid access token: {exc}") from exc

    scopes, roles = extract_scopes_and_roles(claims)
    sub = str(claims.get("sub") or claims.get("preferred_username") or claims.get("azp") or "")
    if not sub:
        raise AuthenticationError("Access token is missing subject identity.")
    username = claims.get("preferred_username") or claims.get("azp") or sub
    client_id = claims.get("azp") or claims.get("client_id") or sub
    exp = claims.get("exp")
    return TokenPrincipal(
        sub=sub,
        username=str(username),
        scopes=scopes,
        roles=roles,
        client_id=str(client_id),
        expires_at=int(exp) if isinstance(exp, (int, float)) else None,
        issuer=str(claims["iss"]),
        auth_method=auth_method,
    )


def require_scope(principal: TokenPrincipal, scope: str) -> None:
    """Enforce that the authenticated principal holds the required scope."""
    if scope not in principal.scopes:
        raise AuthorizationError(f"Insufficient permissions: missing required scope '{scope}'.")


class KeycloakTokenVerifier(TokenVerifier):
    """Official MCP SDK TokenVerifier backed by Keycloak OAuth 2.1 RS256 JWT validation."""

    def __init__(self, resource_server_url: str | None = None) -> None:
        self.resource_server_url = resource_server_url

    async def verify_token(self, token: str) -> AccessToken | None:
        mcp_audience = self.resource_server_url or get_oauth_config()["mcp_resource_url"]
        try:
            principal = validate_token(token, audiences=[mcp_audience])
        except AuthenticationError as exc:
            log.warning("MCP token verification failed: %s", exc)
            return None
        return AccessToken(
            token=token,
            client_id=principal.client_id,
            scopes=sorted(principal.scopes),
            expires_at=principal.expires_at,
            resource=self.resource_server_url,
        )
