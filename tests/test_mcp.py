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
from backend.mcp_client import set_http_transport_override
from backend.mcp_server import mcp
from conftest import mint_token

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
    monkeypatch.setenv("MCP_ACCESS_TOKEN", mint_token(roles=["reader"]))
    async with Client(mcp, elicitation_callback=human(True)) as client:
        pid = data(await client.call_tool("list_products", {}))["products"][0]["id"]
        assert "Forbidden" in error_text(await client.call_tool(
            "create_product", {"name": "Pen", "category": "Stationery", "price": 10, "stock": 5}
        ))
        assert "Forbidden" in error_text(await client.call_tool("update_product", {"product_id": pid, "stock": 1}))
        assert "Forbidden" in error_text(await client.call_tool("delete_product", {"product_id": pid}))

    # Editor token -> create/update work, delete forbidden
    monkeypatch.setenv("MCP_ACCESS_TOKEN", mint_token(roles=["editor"]))
    async with Client(mcp, elicitation_callback=human(True)) as client:
        pid = data(await client.call_tool("list_products", {}))["products"][0]["id"]
        assert "Forbidden" in error_text(await client.call_tool("delete_product", {"product_id": pid}))


async def test_token_verifier_validates_jwt():
    verifier = KeycloakTokenVerifier()
    valid = mint_token(username="alice", roles=["editor"])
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


async def test_http_auth_context_token_is_forwarded_to_backend(monkeypatch):
    """HTTP transport Bearer token in auth_context_var is forwarded to FastAPI."""
    monkeypatch.delenv("MCP_ACCESS_TOKEN", raising=False)
    reader_jwt = mint_token(roles=["reader"])
    token_ctx = auth_context_var.set(
        AuthenticatedUser(AccessToken(token=reader_jwt, client_id="shopdesk-mcp", scopes=["products:read"]))
    )
    try:
        async with Client(mcp) as client:
            page = data(await client.call_tool("list_products", {}))
            assert page["total"] == 4
            assert "Forbidden" in error_text(await client.call_tool(
                "create_product", {"name": "Pen", "category": "Stationery", "price": 10, "stock": 5}
            ))
    finally:
        auth_context_var.reset(token_ctx)


async def test_backend_unavailable_returns_tool_error(monkeypatch):
    set_http_transport_override(None)
    monkeypatch.setenv("API_BASE_URL", "http://127.0.0.1:59999")
    async with Client(mcp) as client:
        msg = error_text(await client.call_tool("list_products", {}))
    assert "Backend API unavailable" in msg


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
