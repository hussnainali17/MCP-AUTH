"""CRACK tests: business-logic abuse."""

import pytest
from mcp import Client

from conftest import VALID, first_id


def test_log_001_zero_price(api):
    """T-LOG-001
    target: POST /api/products
    scenario: Product listed for free.
    input: price = 0
    expected: 400 - a sellable product needs a price > 0
    finding: AT-010
    """
    res = api.post("/api/products", json={**VALID, "price": 0})
    assert res.status_code == 400, f"free product accepted: {res.status_code}"


def test_log_002_sub_paisa_price(api):
    """T-LOG-002
    target: POST /api/products
    scenario: Money with more than 2 decimals / absurdly small values.
    input: price = 0.001 and price = 1e-300
    expected: 400 - INR prices have at most 2 decimals
    finding: AT-010
    """
    codes = [api.post("/api/products", json={**VALID, "price": p}).status_code for p in (0.001, 1e-300)]
    assert codes == [400, 400], f"sub-paisa prices accepted: {codes}"


def test_log_003_stock_beyond_js_safe_integer(api):
    """T-LOG-003
    target: POST /api/products -> UI
    scenario: Stock larger than JavaScript's Number.MAX_SAFE_INTEGER; the UI silently shows a different number.
    input: stock = 2**53 + 1 (9007199254740993)
    expected: 400 - stock capped at a sane maximum
    finding: AT-010
    """
    res = api.post("/api/products", json={**VALID, "stock": 2**53 + 1})
    assert res.status_code == 400, f"stock {2**53 + 1} accepted ({res.status_code}); the browser will display 9007199254740992"


def test_log_004_null_field_silently_ignored(api):
    """T-LOG-004
    target: PUT /api/products/{id}
    scenario: Client sends name: null expecting an error or a clear; API returns 200 and changes nothing.
    input: PUT {"name": null}
    expected: 400
    finding: AT-011
    """
    res = api.put(f"/api/products/{first_id(api)}", json={"name": None})
    assert res.status_code == 400, f"null accepted as no-op: {res.status_code}"


def test_log_005_empty_update_api_vs_mcp(api):
    """T-LOG-005
    target: PUT /api/products/{id}
    scenario: Empty update. MCP rejects it ("Nothing to update"); the REST API accepts it and bumps updatedAt.
    input: PUT {}
    expected: 400, same as MCP
    finding: AT-011
    """
    pid = first_id(api)
    before = api.get(f"/api/products/{pid}").json()["updatedAt"]
    res = api.put(f"/api/products/{pid}", json={})
    assert res.status_code == 400, f"empty update accepted ({res.status_code}); updatedAt {before} -> {res.json().get('updatedAt')}"


def test_log_006_invisible_name(api):
    """T-LOG-006
    target: POST /api/products
    scenario: Name made only of zero-width characters passes the 'required' check but is blank on screen.
    input: name = "\\u200b\\u200b\\u200b"
    expected: 400
    finding: AT-010
    """
    res = api.post("/api/products", json={**VALID, "name": "​​​"})
    assert res.status_code == 400, f"invisible name accepted: {res.status_code}"


def test_log_007_duplicate_products(api):
    """T-LOG-007
    target: POST /api/products
    scenario: Same product (name + category, ignoring case) created twice, splitting stock across duplicates.
    input: POST "Wireless Mouse"/"electronics" (seed has "Wireless Mouse"/"Electronics")
    expected: 409 Conflict
    finding: AT-012
    """
    res = api.post("/api/products", json={**VALID, "name": "Wireless Mouse", "category": "electronics"})
    assert res.status_code == 409, f"duplicate accepted: {res.status_code}"


@pytest.mark.anyio
async def test_log_008_mcp_update_null_vs_api(mcp_server, api):
    """T-LOG-008
    target: MCP update_product
    scenario: MCP update with only product_id and a real change works; confirms MCP rules are the stricter reference.
    input: update_product(product_id, stock=7)
    expected: stock becomes 7
    finding:
    """
    pid = first_id(api)
    async with Client(mcp_server) as c:
        r = await c.call_tool("update_product", {"product_id": pid, "stock": 7})
    assert not r.is_error and r.structured_content["stock"] == 7
