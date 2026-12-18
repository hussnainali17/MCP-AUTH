import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from mcp import Client, StdioServerParameters
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.types import ElicitResult

from backend.auth import KeycloakTokenVerifier
from backend.mcp_app import APP_URI
from backend.mcp_server import mcp
from conftest import TEST_AUDIENCE, TEST_MCP_AUDIENCE, mint_token

pytestmark = pytest.mark.anyio

PROJECT_ROOT = Path(__file__).parent.parent


def human(answer: bool):
    """An elicitation callback that plays the human answering the delete confirmation."""
    async def callback(context, params):
        callback.asked.append(params.message)
        return ElicitResult(action="accept", content={"confirm": answer})
    callback.asked = []
    return callback


def data(result):
    assert not result.is_error, result.content[0].text
    return result.structured_content


def error_text(result):
    assert result.is_error
    return result.content[0].text


async def test_lists_all_crud_tools():
    async with Client(mcp) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == {
        "auth_status",
        "auth_login",
        "auth_logout",
        "list_products",
        "get_product",
        "create_product",
        "update_product",
        "delete_product",
        "browse_products_app",
        "app_list_products",
    }
    assert tools["list_products"].annotations.read_only_hint is True
    assert tools["delete_product"].annotations.destructive_hint is True
    assert list(tools["delete_product"].input_schema["properties"]) == ["product_id"]
    assert tools["browse_products_app"].meta["ui"]["resourceUri"] == APP_URI


async def test_list_is_paged_and_marks_untrusted_text():
    async with Client(mcp) as client:
        page = data(await client.call_tool("list_products", {"limit": 3}))
        assert (page["total"], page["limit"], len(page["products"])) == (4, 3, 3)
        assert "untrusted" in page["notice"]
        nxt = data(await client.call_tool("list_products", {"limit": 3, "offset": 3}))
        assert len(nxt["products"]) == 1
        assert (await client.call_tool("list_products", {"limit": 1000})).is_error


async def test_full_crud_flow_over_mcp():
    async with Client(mcp) as client:
        created = data(await client.call_tool(
            "create_product",
            {"name": "Desk Lamp", "category": "Home", "price": 1299, "stock": 15, "description": "LED, dimmable."},
        ))
        pid = created["id"]

        found = data(await client.call_tool("list_products", {"search": "lamp"}))["products"]
        assert [p["id"] for p in found] == [pid]
        assert data(await client.call_tool("get_product", {"product_id": pid}))["name"] == "Desk Lamp"

        updated = data(await client.call_tool("update_product", {"product_id": pid, "stock": 3}))
        assert (updated["stock"], updated["price"]) == (3, 1299)

        deleted = data(await client.call_tool("delete_product", {"product_id": pid}))
        assert deleted["deleted"]["id"] == pid
        assert "not found" in error_text(await client.call_tool("get_product", {"product_id": pid}))


async def test_delete_missing_product_returns_error():
    async with Client(mcp) as client:
        assert "not found" in error_text(await client.call_tool("delete_product", {"product_id": "does-not-exist"}))


async def test_oauth_scopes_enforced_in_mcp(monkeypatch):
    # Missing token -> Unauthorized
    monkeypatch.delenv("MCP_ACCESS_TOKEN", raising=False)
    async with Client(mcp, elicitation_callback=human(True)) as client:
        assert "Unauthorized" in error_text(await client.call_tool("list_products", {}))

    # Reader token -> list works, create/update/delete forbidden
    monkeypatch.setenv("MCP_ACCESS_TOKEN", mint_token(roles=["reader"], audience=TEST_MCP_AUDIENCE))
    async with Client(mcp, elicitation_callback=human(True)) as client:
        pid = data(await client.call_tool("list_products", {}))["products"][0]["id"]
        assert "Forbidden" in error_text(await client.call_tool(
            "create_product", {"name": "Pen", "category": "Stationery", "price": 10, "stock": 5}
        ))
        assert "Forbidden" in error_text(await client.call_tool("update_product", {"product_id": pid, "stock": 1}))
        assert "Forbidden" in error_text(await client.call_tool("delete_product", {"product_id": pid}))

    # Editor token -> create/update work, delete forbidden
    monkeypatch.setenv("MCP_ACCESS_TOKEN", mint_token(roles=["editor"], audience=TEST_MCP_AUDIENCE))
    async with Client(mcp, elicitation_callback=human(True)) as client:
        pid = data(await client.call_tool("list_products", {}))["products"][0]["id"]
        assert "Forbidden" in error_text(await client.call_tool("delete_product", {"product_id": pid}))


async def test_token_verifier_validates_jwt():
    verifier = KeycloakTokenVerifier()
    valid = mint_token(username="alice", roles=["editor"], audience=TEST_MCP_AUDIENCE)
    access = await verifier.verify_token(valid)
    assert access is not None
    assert set(access.scopes) == {"products:read", "products:create", "products:update"}

    expired = mint_token(username="alice", roles=["editor"], exp_offset=-30)
    assert await verifier.verify_token(expired) is None


async def test_mcp_app_resource_and_context_sharing():
    async with Client(mcp) as client:
        resources = await client.list_resources()
        assert any(str(r.uri) == APP_URI and r.mime_type == "text/html;profile=mcp-app" for r in resources.resources)
        res = await client.read_resource(APP_URI)
        html = res.contents[0].text
        assert "ui/update-model-context" in html
        assert "ui/initialize" in html

        app_data = data(await client.call_tool("browse_products_app", {}))
        assert app_data["total"] == 4


async def test_create_rejects_invalid_arguments():
    async with Client(mcp) as client:
        text = error_text(await client.call_tool(
            "create_product", {"name": " ", "category": "Home", "price": -1, "stock": 1.5}
        ))
    assert "name" in text and "price" in text and "stock" in text


async def test_update_needs_a_field_and_an_existing_product():
    async with Client(mcp) as client:
        pid = data(await client.call_tool("list_products", {}))["products"][0]["id"]
        assert "Nothing to update" in error_text(await client.call_tool("update_product", {"product_id": pid}))
        assert "not found" in error_text(await client.call_tool("update_product", {"product_id": "nope", "stock": 1}))


async def test_mcp_and_rest_api_share_the_same_data(api):
    async with Client(mcp) as client:
        created = data(await client.call_tool(
            "create_product", {"name": "Notebook", "category": "Stationery", "price": 99, "stock": 200}
        ))
    assert api.get(f"/api/products/{created['id']}").json()["name"] == "Notebook"

    api.post("/api/products", json={"name": "Stapler", "category": "Stationery", "price": 150, "stock": 10})
    async with Client(mcp) as client:
        page = data(await client.call_tool("list_products", {"category": "Stationery"}))
    assert {p["name"] for p in page["products"]} == {"Notebook", "Stapler"}


async def test_mcp_rejects_api_audience_token():
    """A token minted for the REST API (`shopdesk-api`) must be rejected by the MCP server."""
    verifier = KeycloakTokenVerifier(resource_server_url=TEST_MCP_AUDIENCE)
    api_token = mint_token(roles=["admin"], audience=TEST_AUDIENCE)
    assert await verifier.verify_token(api_token) is None

    mcp_token = mint_token(roles=["admin"], audience=TEST_MCP_AUDIENCE)
    verified = await verifier.verify_token(mcp_token)
    assert verified is not None
    assert verified.resource == TEST_MCP_AUDIENCE


def test_rest_api_rejects_mcp_audience_token(api):
    """A token minted for the MCP server must be rejected by the REST API (401)."""
    mcp_token = mint_token(roles=["admin"], audience=TEST_MCP_AUDIENCE)
    r = api.get("/api/products", headers={"Authorization": f"Bearer {mcp_token}"})
    assert r.status_code == 401


async def test_reader_forbidden_on_delete_admin_succeeds(monkeypatch):
    """Reader token gets Forbidden on delete_product; admin token succeeds."""
    async with Client(mcp) as client:
        listed = data(await client.call_tool("list_products", {}))
        product_id = listed["products"][0]["id"]

    monkeypatch.setenv("MCP_ACCESS_TOKEN", mint_token(roles=["reader"], audience=TEST_MCP_AUDIENCE))
    async with Client(mcp) as client:
        msg = error_text(await client.call_tool("delete_product", {"product_id": product_id}))
        assert "Forbidden" in msg

    monkeypatch.setenv("MCP_ACCESS_TOKEN", mint_token(roles=["admin"], audience=TEST_MCP_AUDIENCE))
    async with Client(mcp) as client:
        res = data(await client.call_tool("delete_product", {"product_id": product_id}))
        assert res["deleted"]["id"] == product_id


async def test_interactive_pkce_login_switch_users_and_refresh(monkeypatch):
    """Test all interactive OAuth PKCE scenarios:
    1. Admin PKCE login -> read, create, update, delete
    2. Logout & login as reader -> no reuse of admin token
    3. Reader can read, cannot create/update/delete (403)
    4. Expired token triggers refresh_token exchange
    5. Invalid token rejected (401) -> clears session & re-authenticates
    6. Original user token is forwarded to FastAPI
    """
    import base64
    import hashlib
    from urllib.parse import parse_qs, urlparse
    import httpx as _httpx

    from backend import mcp_oauth

    monkeypatch.delenv("MCP_ACCESS_TOKEN", raising=False)
    monkeypatch.setenv("MCP_INTERACTIVE_OAUTH", "1")

    admin_jwt = mint_token(sub="admin-1", username="admin", roles=["admin"], audience=TEST_MCP_AUDIENCE)
    reader_jwt = mint_token(sub="reader-1", username="reader", roles=["reader"], audience=TEST_MCP_AUDIENCE)
    refreshed_reader_jwt = mint_token(sub="reader-1", username="reader", roles=["reader"], exp_offset=600, audience=TEST_MCP_AUDIENCE)

    state_holder = {"active_user": "admin", "refresh_calls": 0, "logout_calls": 0, "pkce_challenges": []}

    def fake_browser(auth_url: str) -> bool:
        qs = parse_qs(urlparse(auth_url).query)
        assert qs["response_type"] == ["code"]
        assert qs["code_challenge_method"] == ["S256"]
        state_holder["pkce_challenges"].append(qs["code_challenge"][0])
        redirect_uri = qs["redirect_uri"][0]
        cb_url = f"{redirect_uri}?code=auth-code-{state_holder['active_user']}&state={qs['state'][0]}"
        resp = _httpx.get(cb_url, timeout=5.0)
        assert resp.status_code == 200
        return True

    def fake_httpx_post(url: str, data: dict | None = None, **_kwargs):
        data = data or {}
        if url.endswith("/token"):
            grant = data.get("grant_type")
            if grant == "authorization_code":
                verifier = data["code_verifier"]
                expected_ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                assert expected_ch == state_holder["pkce_challenges"][-1]
                tok = admin_jwt if data["code"] == "auth-code-admin" else reader_jwt
                return _httpx.Response(200, json={
                    "access_token": tok,
                    "refresh_token": f"refresh-{state_holder['active_user']}",
                    "expires_in": 900,
                    "scope": "openid profile products:read",
                })
            if grant == "refresh_token":
                state_holder["refresh_calls"] += 1
                return _httpx.Response(200, json={
                    "access_token": refreshed_reader_jwt,
                    "refresh_token": "refresh-reader-2",
                    "expires_in": 900,
                })
        if url.endswith("/logout"):
            state_holder["logout_calls"] += 1
            return _httpx.Response(204)
        raise AssertionError(f"Unexpected POST {url}")

    monkeypatch.setattr(mcp_oauth.webbrowser, "open", fake_browser)
    monkeypatch.setattr(mcp_oauth.httpx, "post", fake_httpx_post)

    async with Client(mcp) as client:
        # 1. Unauthenticated -> calling list_products triggers PKCE login as admin
        page = data(await client.call_tool("list_products", {}))
        assert page["total"] == 4
        st = data(await client.call_tool("auth_status", {}))
        assert st["authenticated"] is True and st["username"] == "admin"

        created = data(await client.call_tool(
            "create_product", {"name": "PKCE Bike", "category": "Sports", "price": 5000, "stock": 5}
        ))
        pid = created["id"]
        assert data(await client.call_tool("update_product", {"product_id": pid, "stock": 8}))["stock"] == 8
        assert data(await client.call_tool("delete_product", {"product_id": pid}))["deleted"]["id"] == pid

        # 2. Logout & switch to reader -> does not reuse admin token
        out = data(await client.call_tool("auth_logout", {}))
        assert out["authenticated"] is False and out["logged_out_user"] == "admin"
        assert state_holder["logout_calls"] == 1

        state_holder["active_user"] = "reader"
        login_res = data(await client.call_tool("auth_login", {}))
        assert login_res["username"] == "reader" and login_res["roles"] == ["reader"]

        # 3. Reader can read, cannot create/update/delete
        r_page = data(await client.call_tool("list_products", {}))
        existing_id = r_page["products"][0]["id"]
        assert "Forbidden" in error_text(await client.call_tool(
            "create_product", {"name": "Blocked", "category": "Sports", "price": 100, "stock": 1}
        ))
        assert "Forbidden" in error_text(await client.call_tool("update_product", {"product_id": existing_id, "stock": 1}))
        assert "Forbidden" in error_text(await client.call_tool("delete_product", {"product_id": existing_id}))

        # 4. Expired access token triggers refresh_token automatically
        sess = mcp_oauth.load_session()
        assert sess is not None
        sess.expires_at = 1  # force expired
        mcp_oauth.save_session(sess)
        assert data(await client.call_tool("list_products", {}))["total"] == 4
        assert state_holder["refresh_calls"] == 1
        assert mcp_oauth.load_session().access_token == refreshed_reader_jwt

        # 5. Invalid/tampered token in session rejected by FastAPI (401) -> clears & re-authenticates
        bad_sess = mcp_oauth.load_session()
        bad_sess.access_token = mint_token(sub="hacker", username="hacker", roles=["admin"], exp_offset=-100)
        bad_sess.expires_at = 9999999999  # pretend not expired locally so FastAPI rejects it with 401
        bad_sess.refresh_token = None
        mcp_oauth.save_session(bad_sess)
        assert data(await client.call_tool("list_products", {}))["total"] == 4
        assert mcp_oauth.load_session().username == "reader"


async def test_real_stdio_server_process(data_file):
    """End to end: stdio MCP server -> real FastAPI HTTP server -> SQLite."""
    from backend.api import app as fastapi_app

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    config = uvicorn.Config(fastapi_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)

    try:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "backend.mcp_server"],
            cwd=str(PROJECT_ROOT),
            env={**os.environ, "API_BASE_URL": f"http://127.0.0.1:{port}"},
        )
        async with Client(params) as client:
            assert client.server_info.name == "product-crud"
            created = data(await client.call_tool(
                "create_product", {"name": "Headphones", "category": "Electronics", "price": 1999, "stock": 25}
            ))
            data(await client.call_tool("delete_product", {"product_id": created["id"]}))
            assert "not found" in error_text(await client.call_tool("get_product", {"product_id": created["id"]}))
    finally:
        server.should_exit = True
        thread.join(timeout=5)
