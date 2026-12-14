import json
import time
import uuid

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from backend.auth import clear_jwks_cache, set_jwks_override
from backend.mcp_client import set_http_transport_override
from backend.security import reset_limits
from backend.wag_demo import register_wag_demo_jwks

TEST_ISSUER = "http://localhost:8080/realms/shopdesk"
TEST_AUDIENCE = "shopdesk-api"
TEST_KID = "test-rsa-key-1"

_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_JWK = RSAAlgorithm.to_jwk(_PRIVATE_KEY.public_key(), as_dict=True)
_PUBLIC_JWK["kid"] = TEST_KID
_PUBLIC_JWK["use"] = "sig"
_PUBLIC_JWK["alg"] = "RS256"
_TEST_JWKS = {"keys": [_PUBLIC_JWK]}


def mint_token(
    *,
    sub: str = "user-123",
    username: str = "test-user",
    roles: list[str] | None = None,
    scope: str = "openid profile",
    issuer: str = TEST_ISSUER,
    audience: str = TEST_AUDIENCE,
    exp_offset: int = 300,
    private_key=_PRIVATE_KEY,
    kid: str = TEST_KID,
) -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "sub": sub,
        "aud": audience,
        "azp": "shopdesk-web",
        "preferred_username": username,
        "scope": scope,
        "iat": now,
        "exp": now + exp_offset,
        "jti": str(uuid.uuid4()),
    }
    if roles is not None:
        payload["realm_access"] = {"roles": roles}
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture(autouse=True)
def data_file(tmp_path, monkeypatch):
    """Every test gets its own fresh, seeded database, test JWKS, and clean rate limits."""
    path = tmp_path / "products.db"
    monkeypatch.setenv("DATA_FILE", str(path))
    monkeypatch.setenv("MCP_SESSION_FILE", str(tmp_path / "mcp_session.json"))
    monkeypatch.setenv("MCP_INTERACTIVE_OAUTH", "0")
    monkeypatch.setenv("OAUTH_ISSUER", TEST_ISSUER)
    monkeypatch.setenv("OAUTH_AUDIENCE", TEST_AUDIENCE)
    monkeypatch.setenv("ENABLE_WAG_DEMO", "1")
    monkeypatch.setenv("OAUTH_JWKS_JSON", json.dumps(_TEST_JWKS))
    monkeypatch.setenv("MCP_ACCESS_TOKEN", mint_token(username="mcp-admin", roles=["admin"]))

    from backend.api import app as fastapi_app

    clear_jwks_cache()
    set_jwks_override(_TEST_JWKS, f"{TEST_ISSUER}/protocol/openid-connect/certs")
    register_wag_demo_jwks()
    reset_limits()
    set_http_transport_override(httpx.ASGITransport(app=fastapi_app))
    yield path
    set_http_transport_override(None)
    clear_jwks_cache()


@pytest.fixture
def reader_token():
    return mint_token(sub="reader-1", username="reader", roles=["reader"])


@pytest.fixture
def editor_token():
    return mint_token(sub="editor-1", username="editor", roles=["editor"])


@pytest.fixture
def admin_token():
    return mint_token(sub="admin-1", username="admin", roles=["admin"])


@pytest.fixture
def api(editor_token):
    """Authenticated editor client (can read, create, update; cannot delete)."""
    from backend.api import app

    return TestClient(app, headers={"Authorization": f"Bearer {editor_token}"})


@pytest.fixture
def admin_api(admin_token):
    """Authenticated admin client (full CRUD)."""
    from backend.api import app

    return TestClient(app, headers={"Authorization": f"Bearer {admin_token}"})


@pytest.fixture
def anon():
    from backend.api import app

    return TestClient(app)


@pytest.fixture
def anyio_backend():
    return "asyncio"
