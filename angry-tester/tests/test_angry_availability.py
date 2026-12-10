"""DOWN tests. Bounded: max 5 MB payloads, max 300 requests, subprocess timeouts."""

import json
import math
import os
import subprocess
import sys
import time

import pytest
from mcp import Client

from conftest import PROJECT_ROOT, TEST_KEY, VALID, load_json


def _raw_post(api, body: str):
    return api.post("/api/products", content=body, headers={"Content-Type": "application/json"})


def test_avl_001_infinity_price_bricks_catalog(api):
    """T-AVL-001
    target: POST /api/products then GET /api/products
    scenario: Anonymous user sends a price that overflows to Infinity; afterwards the whole catalog must still load.
    input: {"name":"Boom","category":"X","price":1e999,"stock":1}
    expected: 400 on create AND GET /api/products still 200
    finding: AT-006
    """
    create = _raw_post(api, '{"name":"Boom","category":"X","price":1e999,"stock":1}')
    listing = api.get("/api/products")
    assert create.status_code == 400 and listing.status_code == 200, (
        f"create -> {create.status_code}; GET /api/products afterwards -> {listing.status_code} {listing.text[:60]!r}")


@pytest.mark.anyio
async def test_avl_002_infinity_price_via_mcp(api, mcp_server):
    """T-AVL-002
    target: MCP create_product then GET /api/products
    scenario: Same Infinity price through the MCP tool.
    input: create_product(price=inf)
    expected: Tool error AND catalog still loads
    finding: AT-006
    """
    async with Client(mcp_server) as c:
        result = await c.call_tool("create_product", {**VALID, "price": math.inf})
    listing = api.get("/api/products")
    assert result.is_error and listing.status_code == 200, (
        f"MCP is_error={result.is_error}; GET /api/products afterwards -> {listing.status_code}")


def test_avl_003_nan_price(api):
    """T-AVL-003
    target: POST /api/products
    scenario: NaN literal as price.
    input: {"price": NaN}
    expected: 400 and catalog still loads
    finding:
    """
    create = _raw_post(api, '{"name":"Nan","category":"X","price":NaN,"stock":1}')
    assert create.status_code == 400 and api.get("/api/products").status_code == 200, create.status_code


def test_avl_004_oversized_body(api):
    """T-AVL-004
    target: POST /api/products
    scenario: 5 MB request body; server should refuse before reading/parsing it all.
    input: description of 5,000,000 characters
    expected: 413 Payload Too Large
    finding: AT-009
    """
    res = api.post("/api/products", json={**VALID, "description": "A" * 5_000_000})
    assert res.status_code == 413, f"5 MB body fully read and parsed, got {res.status_code}"


def test_avl_005_deeply_nested_json(api):
    """T-AVL-005
    target: POST /api/products
    scenario: 50,000-level nested JSON to blow the parser's recursion.
    input: '[' * 50000 + ']' * 50000
    expected: Clean 4xx, server still answers afterwards
    finding:
    """
    res = _raw_post(api, "[" * 50_000 + "]" * 50_000)
    assert 400 <= res.status_code < 500 and api.get("/api/products").status_code == 200, res.status_code


def test_avl_006_huge_integer(api):
    """T-AVL-006
    target: POST /api/products
    scenario: 5000-digit integer for stock (beyond Python's int-string conversion limit).
    input: "stock": 9999...(5000 digits)
    expected: Clean 400, not 500
    finding:
    """
    res = _raw_post(api, '{"name":"Big","category":"X","price":1,"stock":' + "9" * 5000 + "}")
    assert res.status_code == 400, f"got {res.status_code}"


def test_avl_007_create_flood_no_rate_limit(api, data_file):
    """T-AVL-007
    target: POST /api/products
    scenario: Anonymous client floods creates; each create rewrites the whole JSON file (O(n) per write).
    input: 300 sequential creates
    expected: Throttled (429) before 300
    finding: AT-009
    """
    t0 = time.perf_counter()
    codes = [api.post("/api/products", json={**VALID, "name": f"flood {i}"}).status_code for i in range(300)]
    elapsed = time.perf_counter() - t0
    assert 429 in codes, (f"300/300 accepted ({sorted(set(codes))}) in {elapsed:.1f}s; "
                          f"file now {data_file.stat().st_size // 1024} KB")


def test_avl_008_api_and_mcp_processes_write_concurrently(data_file):
    """T-AVL-008
    target: backend/store.py _save/_load (shared by API and MCP processes)
    scenario: The API process and the MCP process write the same file at the same time (normal deployment).
    input: 2 processes x 40 creates each, simultaneously
    expected: No process errors, and all 80 products saved (84 incl. seed)
    finding: AT-013
    """
    from backend import store

    store.list_products()  # seed once
    writer = (
        "import sys; from backend import store\n"
        "errors = 0\n"
        "for i in range(40):\n"
        "    try: store.create_product({'name': f'{sys.argv[1]}-{i}', 'category': 'Race', 'price': 1, 'stock': 1, 'description': ''})\n"
        "    except Exception as e: errors += 1; print(type(e).__name__, e, file=sys.stderr)\n"
        "sys.exit(1 if errors else 0)\n"
    )
    env = {**os.environ, "DATA_FILE": str(data_file)}
    procs = [subprocess.Popen([sys.executable, "-c", writer, name], cwd=PROJECT_ROOT, env=env,
                              stderr=subprocess.PIPE, text=True) for name in ("api", "mcp")]
    errs = []
    for p in procs:
        _, err = p.communicate(timeout=60)
        if p.returncode:
            errs.append(err.strip().splitlines()[:2])
    try:
        saved = len([p for p in store.list_products(category="Race", limit=1000) if p["category"] == "Race"])
    except Exception as e:  # storage itself corrupted
        saved = f"unreadable ({type(e).__name__})"
    assert not errs and saved == 80, f"Race products saved: {saved}/80; {len(errs)} process(es) hit errors: {errs}"


def test_avl_009_long_search_query(api):
    """T-AVL-009
    target: GET /api/products?search=
    scenario: 100,000-character search string.
    input: search = 'a' * 60000 (just under the HTTP client's 64 KB query limit)
    expected: 200 within 2 s
    finding:
    """
    t0 = time.perf_counter()
    res = api.get("/api/products", params={"search": "a" * 60_000})
    assert res.status_code == 200 and time.perf_counter() - t0 < 2, res.status_code


def test_avl_010_chunked_oversized_body(api):
    """T-AVL-010
    target: POST /api/products (body-size limit added for AT-009)
    scenario: Same 5 MB body but streamed without Content-Length (chunked), to dodge a header-only check.
    input: generator yielding 80 x 64 KB chunks
    expected: 413
    finding:
    """
    def chunks():
        yield b'{"name":"x","category":"y","price":1,"stock":1,"description":"'
        for _ in range(80):
            yield b"A" * 65536
        yield b'"}'

    res = api.post("/api/products", content=chunks(), headers={"Content-Type": "application/json"})
    assert res.status_code == 413, f"chunked 5 MB body got {res.status_code}"
