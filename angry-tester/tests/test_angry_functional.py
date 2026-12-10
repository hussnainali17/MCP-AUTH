"""Functional positive / negative / boundary tests for the REST API and MCP tools."""

import pytest
from mcp import Client

from conftest import TEST_KEY, VALID, first_id, human, mcp_data, products_of


# ---------- positive ----------

def test_pos_001_api_crud_happy_path(api):
    """T-POS-001
    target: /api/products (all verbs)
    scenario: Create, read, update, delete with the right admin key.
    input: valid product; X-Admin-Key = test key
    expected: 201, 200, 200, 200 then 404
    finding:
    """
    p = api.post("/api/products", json=VALID)
    assert p.status_code == 201
    pid = p.json()["id"]
    assert api.get(f"/api/products/{pid}").status_code == 200
    assert api.put(f"/api/products/{pid}", json={"stock": 1}).json()["stock"] == 1
    assert api.delete(f"/api/products/{pid}", headers={"X-Admin-Key": TEST_KEY}).status_code == 200
    assert api.get(f"/api/products/{pid}").status_code == 404


@pytest.mark.anyio
async def test_pos_002_mcp_crud_happy_path(mcp_server):
    """T-POS-002
    target: MCP tools (all five)
    scenario: Create, list, get, update, delete through MCP.
    input: valid product; the human confirms the delete
    expected: Every call succeeds, final get is 'not found'
    finding:
    """
    async with Client(mcp_server, elicitation_callback=human(True)) as c:
        pid = mcp_data(await c.call_tool("create_product", VALID))["id"]
        assert any(p["id"] == pid for p in products_of(mcp_data(await c.call_tool("list_products", {"search": "angry"}))))
        assert mcp_data(await c.call_tool("get_product", {"product_id": pid}))["name"] == "Angry Pen"
        assert mcp_data(await c.call_tool("update_product", {"product_id": pid, "price": 12.5}))["price"] == 12.5
        mcp_data(await c.call_tool("delete_product", {"product_id": pid}))  # the human confirms in the client
        assert (await c.call_tool("get_product", {"product_id": pid})).is_error


def test_pos_003_combined_filters(api):
    """T-POS-003
    target: GET /api/products?search=&category=
    scenario: Search and category filter together.
    input: search=mouse, category=ELECTRONICS
    expected: Only Wireless Mouse
    finding:
    """
    res = api.get("/api/products", params={"search": "mouse", "category": "ELECTRONICS"}).json()
    assert [p["name"] for p in res] == ["Wireless Mouse"]


@pytest.mark.parametrize("name", ["कॉफ़ी मग ☕", "قلم حبر", "🔥" * 100, "O'Brien \"<&>\" ; % \\"])
def test_pos_004_unicode_rtl_special_names(api, name):
    """T-POS-004
    target: POST/GET /api/products
    scenario: Hindi + emoji, Arabic (RTL), 100 emoji, quotes and special characters round-trip unchanged.
    input: name in [Hindi, Arabic, 100 x emoji, special chars]
    expected: 201 and identical name on read
    finding:
    """
    pid = api.post("/api/products", json={**VALID, "name": name}).json()["id"]
    assert api.get(f"/api/products/{pid}").json()["name"] == name


# ---------- negative ----------

@pytest.mark.parametrize("body", [
    {"category": "X", "price": 1, "stock": 1},
    {**VALID, "price": "10"},
    {**VALID, "stock": True},
    {**VALID, "price": True},
    {**VALID, "stock": 1.5},
    {**VALID, "name": 123},
    [],
    "just a string",
])
def test_neg_001_bad_bodies(api, body):
    """T-NEG-001
    target: POST /api/products
    scenario: Missing fields and wrong types (string price, boolean stock/price, float stock, numeric name, array, string).
    input: 8 malformed bodies
    expected: 400 with an {"error"} message, never 500
    finding:
    """
    res = api.post("/api/products", json=body)
    assert res.status_code == 400 and "error" in res.json(), f"{body!r} -> {res.status_code}"


def test_neg_002_delete_with_empty_key(api):
    """T-NEG-002
    target: DELETE /api/products/{id}
    scenario: Empty X-Admin-Key header.
    input: X-Admin-Key: ""
    expected: 401
    finding:
    """
    assert api.delete(f"/api/products/{first_id(api)}", headers={"X-Admin-Key": ""}).status_code == 401


def test_neg_003_unknown_routes_and_methods(api):
    """T-NEG-003
    target: /api/products
    scenario: Unsupported verb and unknown API route.
    input: PATCH /api/products/{id}; GET /api/nope
    expected: 405 and 404, no 500
    finding:
    """
    assert api.patch(f"/api/products/{first_id(api)}", json={"stock": 1}).status_code == 405
    assert api.get("/api/nope").status_code == 404


@pytest.mark.anyio
async def test_neg_004_mcp_bad_arguments(mcp_server):
    """T-NEG-004
    target: MCP create_product / get_product
    scenario: Missing required argument, wrong type, unknown product.
    input: create_product without price; stock="many"; get_product("nope")
    expected: Tool errors (is_error), server keeps running
    finding:
    """
    async with Client(mcp_server) as c:
        assert (await c.call_tool("create_product", {"name": "x", "category": "y", "stock": 1})).is_error
        assert (await c.call_tool("create_product", {**VALID, "stock": "many"})).is_error
        assert (await c.call_tool("get_product", {"product_id": "nope"})).is_error
        assert not (await c.call_tool("list_products", {})).is_error


# ---------- boundary ----------

@pytest.mark.parametrize("field,ok,bad", [
    ("name", "N" * 100, "N" * 101),
    ("category", "C" * 50, "C" * 51),
    ("description", "D" * 500, "D" * 501),
])
def test_bnd_001_length_limits(api, field, ok, bad):
    """T-BND-001
    target: POST /api/products
    scenario: Exact max length accepted, max+1 rejected.
    input: name 100/101, category 50/51, description 500/501
    expected: 201 then 400
    finding:
    """
    assert api.post("/api/products", json={**VALID, field: ok}).status_code == 201
    assert api.post("/api/products", json={**VALID, field: bad}).status_code == 400


@pytest.mark.parametrize("field,value,code", [
    ("stock", 0, 201), ("stock", -1, 400), ("price", -0.01, 400),
    ("name", "   ", 400), ("name", "", 400), ("category", "\t\n", 400), ("description", "", 201),
])
def test_bnd_002_numeric_and_blank_edges(api, field, value, code):
    """T-BND-002
    target: POST /api/products
    scenario: Zero/negative numbers and empty/whitespace strings.
    input: stock 0/-1, price -0.01, name ''/'   ', category tab+newline, description ''
    expected: valid edges 201, invalid 400
    finding:
    """
    assert api.post("/api/products", json={**VALID, field: value}).status_code == code


def test_bnd_003_strings_are_trimmed(api):
    """T-BND-003
    target: POST /api/products
    scenario: Leading/trailing spaces on name and category.
    input: name "  Pen  ", category " X "
    expected: stored as "Pen" / "X"
    finding:
    """
    p = api.post("/api/products", json={**VALID, "name": "  Pen  ", "category": " X "}).json()
    assert (p["name"], p["category"]) == ("Pen", "X")
