"""REST API + web UI for the product store, secured with OAuth 2.1 (Keycloak PKCE + Bearer JWTs).

Run:  uv run uvicorn backend.api:app --port 4000
"""

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import store
from .auth import (
    AuthenticationError,
    AuthorizationError,
    SCOPE_CREATE,
    SCOPE_DELETE,
    SCOPE_READ,
    SCOPE_UPDATE,
    TokenPrincipal,
    get_oauth_config,
    require_scope,
    validate_token,
)
from .models import ProductIn, ProductUpdate
from .security import BodySizeLimit, SecurityHeaders, failed_keys, writes
from .wag_demo import exchange_workload_assertion, issue_simulated_workload_assertion, register_wag_demo_jwks

log = logging.getLogger("uvicorn.error")
PUBLIC_DIR = Path(__file__).parent.parent / "public"
DOCS = os.environ.get("ENABLE_API_DOCS") == "1"


@asynccontextmanager
async def lifespan(_: FastAPI):
    cfg = get_oauth_config()
    register_wag_demo_jwks()
    log.info("OAuth 2.1 enabled: issuer=%s audiences=%s", cfg["issuer"], cfg["audiences"])
    yield


app = FastAPI(
    title="ShopDesk Product API",
    lifespan=lifespan,
    docs_url="/docs" if DOCS else None,
    redoc_url="/redoc" if DOCS else None,
    openapi_url="/openapi.json" if DOCS else None,
)
app.add_middleware(BodySizeLimit)
app.add_middleware(SecurityHeaders)


def error(status: int, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": message})


def client_id(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _extract_bearer(authorization: str | None) -> str:
    if not authorization:
        raise AuthenticationError("Missing Authorization header. Send 'Authorization: Bearer <access_token>'.")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthenticationError("Invalid Authorization header format. Expected 'Bearer <access_token>'.")
    return token.strip()


def authenticate_request(request: Request, authorization: str | None = Header(default=None)) -> TokenPrincipal:
    """Validate Bearer JWT and return TokenPrincipal (401 on invalid/missing/expired token)."""
    client = client_id(request)
    if failed_keys.full(client):
        raise HTTPException(429, "Too many invalid authentication attempts. Try again in 15 minutes.")
    if not authorization:
        raise HTTPException(
            401,
            "Missing Authorization header. Send 'Authorization: Bearer <access_token>'.",
            headers={"WWW-Authenticate": 'Bearer realm="shopdesk"'},
        )
    try:
        token = _extract_bearer(authorization)
        return validate_token(token)
    except AuthenticationError as exc:
        failed_keys.hit(client)
        log.warning("[audit] authentication failed from %r on %s %s: %s", client, request.method, request.url.path, exc)
        raise HTTPException(
            401,
            str(exc),
            headers={"WWW-Authenticate": 'Bearer realm="shopdesk", error="invalid_token"'},
        ) from None


def require_permission(scope: str, *, rate_limit_write: bool = False):
    """Dependency factory enforcing both authentication (401) and scope authorization (403)."""

    def _dependency(request: Request, principal: TokenPrincipal = Depends(authenticate_request)) -> TokenPrincipal:
        client = client_id(request)
        try:
            require_scope(principal, scope)
        except AuthorizationError as exc:
            log.warning(
                "[audit] forbidden for user=%r scopes=%s required=%s on %s %s",
                principal.username,
                sorted(principal.scopes),
                scope,
                request.method,
                request.url.path,
            )
            raise HTTPException(403, str(exc)) from None

        if rate_limit_write:
            if writes.full(client):
                raise HTTPException(429, "Too many changes. Slow down and try again in a minute.")
            writes.hit(client)
        return principal

    return _dependency


require_read = require_permission(SCOPE_READ)
require_create = require_permission(SCOPE_CREATE, rate_limit_write=True)
require_update = require_permission(SCOPE_UPDATE, rate_limit_write=True)
require_delete = require_permission(SCOPE_DELETE, rate_limit_write=True)


@app.exception_handler(StarletteHTTPException)
async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail}, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    errors = exc.errors()
    if any(e["type"] == "json_invalid" for e in errors):
        return error(400, "Invalid JSON body")
    parts = []
    for e in errors:
        loc = [str(x) for x in e["loc"] if x != "body"]
        parts.append(f"{'.'.join(loc) or 'body'}: {e['msg']}")
    return error(400, "; ".join(parts))


@app.exception_handler(store.DuplicateProductError)
async def duplicate_error(_: Request, exc: store.DuplicateProductError) -> JSONResponse:
    return error(409, str(exc))


@app.get("/api/auth/config")
def auth_config():
    """Public OAuth 2.1 / Keycloak endpoints and client ID for the SPA PKCE flow."""
    cfg = get_oauth_config()
    return {
        "issuer": cfg["public_issuer"],
        "client_id": cfg["client_id"],
        "authorization_endpoint": cfg["authorization_endpoint"],
        "token_endpoint": cfg["token_endpoint"],
        "logout_endpoint": cfg["logout_endpoint"],
        "scopes_supported": cfg["scopes_supported"],
    }


@app.get("/api/auth/me")
def auth_me(principal: TokenPrincipal = Depends(authenticate_request)):
    """Return the authenticated principal's identity, roles, and effective scopes."""
    return {
        "sub": principal.sub,
        "username": principal.username,
        "roles": sorted(principal.roles),
        "scopes": sorted(principal.scopes),
        "client_id": principal.client_id,
        "issuer": principal.issuer,
        "auth_method": principal.auth_method,
        "expires_at": principal.expires_at,
    }


@app.post("/api/oauth/wag-demo-assertion")
def wag_demo_assertion(agent_id: str = Form("agent:inventory-sync")):
    """WAG-inspired PoC helper: mint a simulated platform-signed workload assertion JWT."""
    if os.environ.get("ENABLE_WAG_DEMO", "1") != "1":
        raise HTTPException(404, "WAG demo is disabled.")
    try:
        assertion = issue_simulated_workload_assertion(agent_id)
    except AuthorizationError as exc:
        raise HTTPException(403, str(exc)) from None
    return {
        "assertion": assertion,
        "agent_id": agent_id,
        "demo_notice": "WAG-inspired local PoC only; not an official Anthropic Claude WAG token.",
    }


@app.post("/api/oauth/wag-exchange")
def wag_token_exchange(
    grant_type: str = Form(...),
    assertion: str = Form(...),
    scope: str | None = Form(default=None),
):
    """WAG-inspired PoC endpoint: RFC 7523 jwt-bearer exchange for a scoped access token."""
    if os.environ.get("ENABLE_WAG_DEMO", "1") != "1":
        raise HTTPException(404, "WAG demo is disabled.")
    try:
        return exchange_workload_assertion(grant_type, assertion, requested_scope=scope)
    except AuthenticationError as exc:
        raise HTTPException(401, str(exc)) from None
    except AuthorizationError as exc:
        raise HTTPException(403, str(exc)) from None


@app.get("/api/products", dependencies=[Depends(require_read)])
def list_products(
    response: Response,
    search: str | None = None,
    category: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    response.headers["X-Total-Count"] = str(store.count_products(search=search, category=category))
    return store.list_products(search=search, category=category, limit=limit, offset=offset)


@app.get("/api/products/{product_id}", dependencies=[Depends(require_read)])
def get_product(product_id: str):
    product = store.get_product(product_id)
    return product if product else error(404, "Product not found")


@app.post("/api/products", status_code=201)
def create_product(body: ProductIn, principal: TokenPrincipal = Depends(require_create)):
    product = store.create_product(body.model_dump())
    log.info("[audit] product created by %r (%s): %r", principal.username, principal.auth_method, product["id"])
    return product


@app.put("/api/products/{product_id}")
def update_product(product_id: str, body: ProductUpdate, principal: TokenPrincipal = Depends(require_update)):
    product = store.update_product(product_id, body.changes())
    if not product:
        return error(404, "Product not found")
    log.info("[audit] product updated by %r (%s): %r", principal.username, principal.auth_method, product_id)
    return product


@app.delete("/api/products/{product_id}")
def delete_product(product_id: str, principal: TokenPrincipal = Depends(require_delete)):
    deleted = store.delete_product(product_id)
    if not deleted:
        return error(404, "Product not found")
    log.info("[audit] product deleted by %r (%s): %r (%r)", principal.username, principal.auth_method, deleted["id"], deleted["name"])
    return {"deleted": deleted}


# The web UI. Mounted last so it never shadows the /api routes.
app.mount("/", StaticFiles(directory=PUBLIC_DIR, html=True), name="ui")
