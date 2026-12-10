import sqlite3

from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import mint_token

NEW = {"name": "USB-C Cable", "category": "Electronics", "price": 299, "stock": 50, "description": "1m braided."}


def test_list_returns_seed_data(api):
    res = api.get("/api/products")
    assert res.status_code == 200
    assert {p["name"] for p in res.json()} >= {"Wireless Mouse", "Cotton T-Shirt"}


def test_list_filters_by_search_and_category(api):
    assert [p["name"] for p in api.get("/api/products", params={"search": "keyboard"}).json()] == ["Mechanical Keyboard"]
    assert {p["category"] for p in api.get("/api/products", params={"category": "electronics"}).json()} == {"Electronics"}
    assert api.get("/api/products", params={"search": "insulated"}).json()[0]["name"] == "Steel Water Bottle"


def test_create_get_update_flow(api):
    created = api.post("/api/products", json=NEW)
    assert created.status_code == 201
    product = created.json()
    assert product["id"] and product["createdAt"] == product["updatedAt"]

    assert api.get(f"/api/products/{product['id']}").json()["name"] == "USB-C Cable"

    updated = api.put(f"/api/products/{product['id']}", json={"price": 249.5, "stock": 40})
    assert updated.status_code == 200
    body = updated.json()
    assert (body["price"], body["stock"], body["name"]) == (249.5, 40, "USB-C Cable")


def test_create_trims_and_defaults_description(api):
    res = api.post("/api/products", json={"name": "  Pen  ", "category": " Stationery ", "price": 10, "stock": 5})
    assert res.status_code == 201
    assert (res.json()["name"], res.json()["category"], res.json()["description"]) == ("Pen", "Stationery", "")


def test_create_rejects_invalid_body(api):
    res = api.post("/api/products", json={"name": " ", "category": "X", "price": -5, "stock": 1.5})
    assert res.status_code == 400
    error = res.json()["error"]
    assert "name" in error and "price" in error and "stock" in error


def test_create_rejects_string_numbers_and_unknown_fields(api):
    assert api.post("/api/products", json={**NEW, "price": "299"}).status_code == 400
    assert api.post("/api/products", json={**NEW, "colour": "red"}).status_code == 400


def test_invalid_json_body(api):
    res = api.post("/api/products", content="{not json", headers={"Content-Type": "application/json"})
    assert res.status_code == 400
    assert res.json() == {"error": "Invalid JSON body"}


def test_update_rejects_null_and_empty(api):
    pid = api.get("/api/products").json()[0]["id"]
    assert api.put(f"/api/products/{pid}", json={}).status_code == 400
    assert api.put(f"/api/products/{pid}", json={"name": None}).status_code == 400


def test_update_rejects_unknown_fields_and_missing_product(api):
    pid = api.get("/api/products").json()[0]["id"]
    assert api.put(f"/api/products/{pid}", json={"id": "hack"}).status_code == 400
    assert api.put("/api/products/nope", json={"stock": 1}).status_code == 404


def test_get_missing_product(api):
    res = api.get("/api/products/does-not-exist")
    assert res.status_code == 404
    assert res.json() == {"error": "Product not found"}


def test_delete_requires_delete_scope(api, admin_token):
    pid = api.get("/api/products").json()[0]["id"]

    # Editor token has read/create/update, but NOT products:delete -> 403 Forbidden
    forbidden = api.delete(f"/api/products/{pid}")
    assert forbidden.status_code == 403

    assert api.get(f"/api/products/{pid}").status_code == 200  # still there

    ok = api.delete(f"/api/products/{pid}", headers={"Authorization": f"Bearer {admin_token}"})
    assert ok.status_code == 200
    assert ok.json()["deleted"]["id"] == pid
    assert api.get(f"/api/products/{pid}").status_code == 404
    assert api.delete(f"/api/products/{pid}", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 404


def test_data_persists_to_database(api, data_file):
    api.post("/api/products", json=NEW)
    with sqlite3.connect(data_file) as conn:
        assert conn.execute("SELECT price_paise FROM products WHERE name = 'USB-C Cable'").fetchone() == (29900,)


def test_oauth_401_and_403_enforcement(anon, reader_token, editor_token, admin_token):
    # Unauthenticated -> 401 on all product routes including GET
    res = anon.get("/api/products")
    assert res.status_code == 401
    assert "Bearer" in res.headers.get("www-authenticate", "")
    assert anon.post("/api/products", json=NEW).status_code == 401

    # Expired, bad signature, wrong issuer, wrong audience -> 401
    expired = mint_token(roles=["admin"], exp_offset=-10)
    assert anon.get("/api/products", headers={"Authorization": f"Bearer {expired}"}).status_code == 401

    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    bad_sig = mint_token(roles=["admin"], private_key=other_key)
    assert anon.get("/api/products", headers={"Authorization": f"Bearer {bad_sig}"}).status_code == 401

    wrong_iss = mint_token(roles=["admin"], issuer="https://evil.example/realms/fake")
    assert anon.get("/api/products", headers={"Authorization": f"Bearer {wrong_iss}"}).status_code == 401

    wrong_aud = mint_token(roles=["admin"], audience="other-api")
    assert anon.get("/api/products", headers={"Authorization": f"Bearer {wrong_aud}"}).status_code == 401

    # Reader role -> 200 on GET, 403 on POST/PUT/DELETE
    r_headers = {"Authorization": f"Bearer {reader_token}"}
    assert anon.get("/api/products", headers=r_headers).status_code == 200
    pid = anon.get("/api/products", headers=r_headers).json()[0]["id"]
    assert anon.post("/api/products", json=NEW, headers=r_headers).status_code == 403
    assert anon.put(f"/api/products/{pid}", json={"stock": 1}, headers=r_headers).status_code == 403
    assert anon.delete(f"/api/products/{pid}", headers=r_headers).status_code == 403

    # Scope downscoping: admin user with explicit narrow scope 'products:read' -> 403 on POST
    narrow_admin = mint_token(roles=["admin"], scope="openid products:read")
    assert anon.post("/api/products", json=NEW, headers={"Authorization": f"Bearer {narrow_admin}"}).status_code == 403


def test_duplicate_is_conflict(api):
    assert api.post("/api/products", json=NEW).status_code == 201
    res = api.post("/api/products", json={**NEW, "name": "usb-c  cable"})
    assert res.status_code == 409


def test_list_is_paginated(api):
    res = api.get("/api/products", params={"limit": 2, "offset": 1})
    assert res.headers["X-Total-Count"] == "4"
    assert [p["name"] for p in res.json()] == ["Mechanical Keyboard", "Cotton T-Shirt"]
    assert api.get("/api/products", params={"limit": 501}).status_code == 400


def test_auth_config_and_me(anon, editor_token):
    cfg = anon.get("/api/auth/config")
    assert cfg.status_code == 200
    assert cfg.json()["client_id"] == "shopdesk-web"

    me = anon.get("/api/auth/me", headers={"Authorization": f"Bearer {editor_token}"})
    assert me.status_code == 200
    assert me.json()["username"] == "editor"
    assert set(me.json()["scopes"]) == {"products:read", "products:create", "products:update"}


def test_wag_demo_exchange_and_least_privilege(anon):
    # Mint a simulated workload assertion for 'agent:catalog-reader'
    a_res = anon.post("/api/oauth/wag-demo-assertion", data={"agent_id": "agent:catalog-reader"})
    assert a_res.status_code == 200
    assertion = a_res.json()["assertion"]

    # Exchange via RFC 7523 jwt-bearer
    ex = anon.post(
        "/api/oauth/wag-exchange",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        },
    )
    assert ex.status_code == 200
    wag_token = ex.json()["access_token"]
    assert ex.json()["scope"] == "products:read"

    # Can read, cannot create
    w_headers = {"Authorization": f"Bearer {wag_token}"}
    assert anon.get("/api/products", headers=w_headers).status_code == 200
    assert anon.post("/api/products", json=NEW, headers=w_headers).status_code == 403

    # Requesting scope beyond agent policy -> 403
    over = anon.post(
        "/api/oauth/wag-exchange",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
            "scope": "products:delete",
        },
    )
    assert over.status_code == 403


def test_web_ui_is_served(anon):
    res = anon.get("/")
    assert res.status_code == 200
    assert "ShopDesk" in res.text
    assert "Keycloak" in res.text
    assert anon.get("/app.js").status_code == 200
