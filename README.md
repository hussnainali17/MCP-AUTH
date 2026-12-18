# ShopDesk Product CRUD + OAuth 2.1 MCP Server

A product catalog managed via **FastAPI REST API + Web UI** and an **official Python MCP SDK (`mcp>=2.0`) server**, backed by a shared SQLite database (`backend/data/products.db`) and secured end-to-end with **OAuth 2.1 (Authorization Code + PKCE)** via **Keycloak**.

---

## How to Run the Project

### Prerequisites
- **Python 3.12+**
- **[uv](https://docs.astral.sh/uv/)** (`pip install uv` or `irm https://astral.sh/uv/install.ps1 | iex`)
- **Docker & Docker Compose** (for running Keycloak locally)

### Step 1: Install Dependencies

```bash
uv sync
```

### Step 2: Start Keycloak (Identity Provider)

```bash
docker compose up -d
```

Wait ~15–20 seconds for Keycloak to initialize on `http://localhost:8080`. It automatically imports [keycloak/realm-shopdesk.json](keycloak/realm-shopdesk.json) with the `shopdesk` realm, PKCE (`S256`) clients, scopes, and 3 demo users:

| Username | Password | Role | Scopes |
|---|---|---|---|
| `reader` | `reader123` | `reader` | `products:read` |
| `editor` | `editor123` | `editor` | `products:read`, `products:create`, `products:update` |
| `admin` | `admin123` | `admin` | `products:read`, `products:create`, `products:update`, `products:delete` |

*(Keycloak Admin Console: `http://localhost:8080` — `admin` / `admin`)*

### Step 3: Run the FastAPI REST API + Web UI

```bash
uv run uvicorn backend.api:app --port 4000
```

1. Open **`http://localhost:4000`** in your browser.
2. Click **Sign in with Keycloak (PKCE)** and log in as `reader`, `editor`, or `admin`.
3. Optional: enable Swagger UI at `http://localhost:4000/docs` by setting `ENABLE_API_DOCS=1` before running `uvicorn`.

### Step 4: Run the MCP Server & Claude Desktop (Interactive OAuth 2.0 + PKCE)

> **Why `stdio` + local PKCE?** Claude Desktop's `claude_desktop_config.json` only launches local `stdio` processes (it does not connect to unencrypted `http://127.0.0.1` Streamable HTTP endpoints). Instead, `backend/mcp_server.py` runs an **interactive OAuth 2.0 Authorization Code + PKCE (`S256`)** flow directly on `127.0.0.1`:
> 1. When Claude calls a tool while unauthenticated, the MCP server opens your browser to **Keycloak** (`http://localhost:8080`).
> 2. Sign in as **`admin`** (`admin123`) or **`reader`** (`reader123`).
> 3. The server receives the callback on `http://127.0.0.1:<port>/callback`, exchanges the code with PKCE `code_verifier` for `access_token` + `refresh_token`, and stores the session locally (`backend/data/mcp_session.json`).
>
> **Audience Isolation (No Token Passthrough):** The MCP server validates tokens strictly against `MCP_RESOURCE_URL` (`http://127.0.0.1:8000/mcp`) and enforces `products:*` scopes before calling `backend/store.py` directly—it never forwards caller tokens to the FastAPI REST API (`shopdesk-api`).
> 4. Every MCP tool forwards your Bearer token to **FastAPI** (`http://127.0.0.1:4000`), which independently validates the JWT and enforces `products:*` scopes.
> 5. To switch users inside Claude chat without editing any config file, use **`auth_logout`** and **`auth_login`** (or check **`auth_status`**).

**Option A — Claude Desktop (`stdio`, interactive browser PKCE):**
Ensure FastAPI is running on `:4000` and Keycloak on `:8080`. No `MCP_ACCESS_TOKEN` is needed in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "product-crud": {
      "command": "C:\\Users\\R Y Z E N\\.local\\bin\\uv.exe",
      "args": ["--directory", "D:\\hussnain\\NETSOL-INTERNSHIP\\MCP-TASK", "run", "--no-active", "python", "-m", "backend.mcp_server"],
      "env": {
        "OAUTH_ISSUER": "http://localhost:8080/realms/shopdesk",
        "OAUTH_AUDIENCE": "shopdesk-api",
        "API_BASE_URL": "http://127.0.0.1:4000"
      }
    }
  }
}
```

**Option B — Streamable HTTP (for OAuth-capable HTTP clients on `http://127.0.0.1:8000/mcp`):**

```bash
uv run python -m backend.mcp_server --http --port 8000
```

### Step 5: Run the Automated Test Suite

Tests use an in-memory RSA keypair + mocked JWKS, so they run **without** needing Docker/Keycloak running:

```bash
uv run pytest -v
```

### Step 6: Try the WAG-Inspired Local PoC (Optional)

With the FastAPI server running on port `4000`:

```powershell
$assertion = (Invoke-RestMethod -Method Post http://localhost:4000/api/oauth/wag-demo-assertion -Body @{agent_id="agent:catalog-reader"}).assertion
$tok = (Invoke-RestMethod -Method Post http://localhost:4000/api/oauth/wag-exchange -Body @{grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer"; assertion=$assertion}).access_token
Invoke-RestMethod http://localhost:4000/api/products -Headers @{Authorization="Bearer $tok"}
```

---

## Implemented Features

1. **OAuth 2.1 Authentication (Authorization Code + PKCE `S256`)**: Keycloak (`shopdesk` realm) replaces static `EDITOR_KEY` / `ADMIN_KEY` secrets.
2. **Scope & Role-Based Authorization**:
   - `products:read` — `GET /api/products`, `GET /api/products/{id}`, `list_products`, `get_product`, `browse_products_app`
   - `products:create` — `POST /api/products`, `create_product`
   - `products:update` — `PUT /api/products/{id}`, `update_product`
   - `products:delete` — `DELETE /api/products/{id}`, `delete_product` (with human-in-the-loop MCP elicitation)
3. **Unified REST & MCP Token Validation**: RS256 JWT validation (signature via JWKS, `iss`, `aud`, `exp`) returning `401 Unauthorized` (`WWW-Authenticate: Bearer`) for invalid/missing/expired tokens and `403 Forbidden` for insufficient scopes.
4. **Microsoft Context Sharing (MCP App)**: `ui://shopdesk/products-app.html` (`text/html;profile=mcp-app`) + `browse_products_app` tool allowing users to select products and push context to the AI agent via `ui/update-model-context`.
5. **Claude WAG Exploration & WAG-Inspired Local PoC**: Clearly labelled `RFC 7523` (`urn:ietf:params:oauth:grant-type:jwt-bearer`) workload assertion exchange simulation (`backend/wag_demo.py`)—see [Claude WAG Section](#claude-wag-workload-authorization-grant) below.

---

## OAuth 2.1 Authentication Flow Diagram

```mermaid
flowchart LR
    U["User / Browser SPA"] -->|"1. Generate code_verifier & S256 code_challenge"| U
    U -->|"2. GET /auth (response_type=code, code_challenge, state)"| KC["Keycloak IdP (:8080)"]
    KC -->|"3. Login & Consent -> Redirect with ?code=...&state=..."| U
    U -->|"4. POST /token (code + code_verifier)"| KC
    KC -->|"5. RS256 Access Token (JWT) + ID Token"| U
    U -->|"6. Authorization: Bearer <JWT>"| API["FastAPI REST API (:4000)"]
    MCPClient["MCP Client (HTTP / stdio)"] -->|"Authorization: Bearer <JWT>"| MCP["MCP Server (:8000 /mcp)"]
    API -->|"Fetch & cache JWKS"| KC
    MCP -->|"Fetch & cache JWKS"| KC
```

---

## End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant User as User / Browser
    participant Web as ShopDesk Web UI
    participant KC as Keycloak (:8080/realms/shopdesk)
    participant API as FastAPI / MCP Server
    participant DB as SQLite (products.db)

    User->>Web: Click "Sign in with Keycloak (PKCE)"
    Web->>Web: Generate code_verifier, S256 code_challenge, state
    Web->>KC: GET /protocol/openid-connect/auth?code_challenge=...
    KC-->>User: Login form (reader / editor / admin)
    User->>KC: Submit credentials
    KC-->>Web: Redirect /?code=...&state=...
    Web->>Web: Verify state matches
    Web->>KC: POST /protocol/openid-connect/token (code + code_verifier)
    KC-->>Web: access_token (RS256 JWT with roles & scopes)

    Web->>API: GET /api/products (Authorization: Bearer <token>)
    API->>KC: Fetch JWKS (cached) & verify sig, iss, aud, exp
    API->>API: Check scope "products:read"
    API->>DB: SELECT * FROM products
    DB-->>API: Product rows
    API-->>Web: 200 OK + JSON products

    Note over Web,API: If token missing/expired -> 401 Unauthorized<br/>If token lacks required scope (e.g. reader calling DELETE) -> 403 Forbidden
```

---

## Authentication vs. Authorization

| Concept | Question Answered | How ShopDesk Implements It | Error on Failure |
|---|---|---|---|
| **Authentication (AuthN)** | *"Who are you, and is your credential genuine?"* | Validates the RS256 Bearer JWT against Keycloak's JWKS: **signature**, **issuer (`iss`)**, **audience (`aud`)**, and **expiry (`exp`)**. | **HTTP `401 Unauthorized`** (with `WWW-Authenticate: Bearer`) / MCP `Unauthorized` |
| **Authorization (AuthZ)** | *"Are you allowed to perform this specific action?"* | Extracts `products:*` scopes (and Keycloak `reader`/`editor`/`admin` roles, intersecting with requested `scope` for least privilege) and checks the operation's required scope. | **HTTP `403 Forbidden`** / MCP `Forbidden` |

### Role-to-Scope Mapping (Keycloak `shopdesk` Realm)

| Demo User | Password | Keycloak Role | Effective Scopes | Allowed Operations |
|---|---|---|---|---|
| `reader` | `reader123` | `reader` | `products:read` | List & view products (`GET`, `list_products`, `get_product`, `browse_products_app`) |
| `editor` | `editor123` | `editor` | `products:read`, `products:create`, `products:update` | Read + Create + Update (`POST`, `PUT`, `create_product`, `update_product`) |
| `admin` | `admin123` | `admin` | `products:read`, `products:create`, `products:update`, `products:delete` | Full CRUD including Delete (`DELETE`, `delete_product` with human confirmation) |

---

## API-Key-to-OAuth 2.1 Migration Guide

| Aspect | Legacy (Task 1 — Static API Keys) | Current (Task 2 — OAuth 2.1 + PKCE) |
|---|---|---|
| **Credential Type** | Long-lived shared secrets (`EDITOR_KEY`, `ADMIN_KEY`) | Short-lived, signed RS256 JWTs (`access_token`, 15-min TTL) |
| **Transport Header** | `X-Api-Key` / `X-Admin-Key` | Standard `Authorization: Bearer <access_token>` |
| **Read Access** | Unauthenticated (`GET /api/products` open to all) | Authenticated & scoped (`products:read` required on both REST & MCP) |
| **Web UI Auth** | User typed raw `EDITOR_KEY` / `ADMIN_KEY` into `<input type="password">` | Browser OAuth 2.1 Authorization Code + PKCE (`S256`) flow via Keycloak |
| **MCP Server Auth** | Env vars `EDITOR_KEY` / `ADMIN_KEY` checked locally | Official MCP SDK `TokenVerifier` + `AuthSettings` (`/.well-known/oauth-protected-resource`) over HTTP; `MCP_ACCESS_TOKEN` over stdio |
| **Granularity** | Coarse (all-or-nothing editor/admin) | Fine-grained scopes (`products:read`, `products:create`, `products:update`, `products:delete`) + least-privilege intersection |
| **Revocation & Audit** | Manual env var rotation; no per-user identity | Short token expiry, centralized Keycloak session/user management, per-user `sub`/`username` audit logs |

---

## Microsoft Context Sharing (MCP App + `ui/update-model-context`)

[backend/mcp_app.py](file:///d:/hussnain/NETSOL-INTERNSHIP/MCP-TASK/backend/mcp_app.py) serves a self-contained MCP App at `ui://shopdesk/products-app.html` (`mime_type="text/html;profile=mcp-app"`), linked to the `browse_products_app` tool via `_meta.ui.resourceUri`.

- The app completes the MCP Apps (`ext-apps` / SEP-1865) `ui/initialize` handshake over `postMessage`.
- Users can filter products, select items with checkboxes, and click **Share Selected** to send a `ui/update-model-context` JSON-RPC request to the host, attaching the selected product details to the AI model's context without triggering an immediate turn.
- **Clear Context** sends `ui/update-model-context` with `content: []`.

---

## Claude WAG (Workload Authorization Grant)

**What we found:** Anthropic's **Workload Authorization Grant (WAG)** is an `RFC 7523` (`jwt-bearer`) standard where a hosting agent platform (such as Anthropic's *Claude Managed Agents* or *Claude Tag*, currently in beta) issues a short-lived, platform-signed workload identity JWT so each AI agent can exchange it for a tightly scoped, auditable access token without shared API keys. Because official Claude WAG assertions are issued only by Anthropic's hosted agent platform, they cannot be generated natively in an offline local environment.

**What we built (Clearly Labelled PoC):** [backend/wag_demo.py](backend/wag_demo.py) provides a **WAG-inspired local proof-of-concept** (explicitly labelled as an educational simulation, *not* official Anthropic compatibility):
1. `POST /api/oauth/wag-demo-assertion`: Simulates a platform issuing a short-lived signed workload assertion JWT for an agent identity (`agent:catalog-reader`, `agent:inventory-sync`, or `agent:catalog-admin`).
2. `POST /api/oauth/wag-exchange`: Accepts `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` + `assertion`, verifies the signature/issuer/audience/expiry, enforces the agent's least-privilege policy, and mints a 120-second scoped `Bearer` access token accepted by both `/api/products` and the MCP server.

---

## Local Setup & Demo

### 1. Install Dependencies

Requires Python 3.12+, [uv](https://docs.astral.sh/uv/), and Docker (for Keycloak).

```bash
uv sync
```

### 2. Start Keycloak (with Pre-Configured `shopdesk` Realm)

```bash
docker compose up -d
```

Keycloak starts on `http://localhost:8080` and imports [keycloak/realm-shopdesk.json](file:///d:/hussnain/NETSOL-INTERNSHIP/MCP-TASK/keycloak/realm-shopdesk.json) automatically (admin console: `admin` / `admin`).

### 3. Run the Web App + REST API

```bash
uv run uvicorn backend.api:app --port 4000
```

Open `http://localhost:4000` and click **Sign in with Keycloak (PKCE)**. Try logging in as `reader` (`reader123`), `editor` (`editor123`), or `admin` (`admin123`) to observe role-based UI and API enforcement.

### 4. Run the MCP Server

**Over Streamable HTTP (OAuth 2.1 Protected Resource on `http://127.0.0.1:8000/mcp`):**

```bash
uv run python -m backend.mcp_server --http --port 8000
```

**Over stdio (with an OAuth access token in `MCP_ACCESS_TOKEN`):**

```bash
MCP_ACCESS_TOKEN="<your-jwt>" uv run python -m backend.mcp_server
```

### 5. Demo the WAG-Inspired Token Exchange (PowerShell)

```powershell
$assertion = (Invoke-RestMethod -Method Post http://localhost:4000/api/oauth/wag-demo-assertion -Body @{agent_id="agent:catalog-reader"}).assertion
$tok = (Invoke-RestMethod -Method Post http://localhost:4000/api/oauth/wag-exchange -Body @{grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer"; assertion=$assertion}).access_token
Invoke-RestMethod http://localhost:4000/api/products -Headers @{Authorization="Bearer $tok"}
```

### 6. Run Tests

```bash
uv run pytest -v
```

`tests/` runs **30 tests** covering all original CRUD/validation/SQLite/elicitation behaviors plus OAuth 2.1 `401`/`403` enforcement, JWT signature/issuer/audience/expiry checks, scope downscoping, MCP App `ui://` resource & `ui/update-model-context`, and the WAG-inspired `jwt-bearer` exchange.

---

## Project Layout

```text
backend/
  auth.py        OAuth 2.1 RS256 JWT + JWKS validation, scope/role extraction, MCP TokenVerifier
  api.py         FastAPI REST API + OAuth /api/auth/* + WAG PoC endpoints + serves public/
  mcp_server.py  Official MCP SDK server with AuthSettings, scope checks, elicitation, MCP App
  mcp_app.py     Self-contained MCP App HTML (ui://shopdesk/products-app.html) with ui/update-model-context
  wag_demo.py    WAG-inspired RFC 7523 jwt-bearer local PoC (clearly labelled simulation)
  models.py      Shared Pydantic validation rules
  store.py       Shared SQLite store (WAL mode)
  security.py    Lockout, write rate limit, 64 KB body-size cap, CSP & security headers
keycloak/
  realm-shopdesk.json  Pre-configured Keycloak realm (clients, PKCE S256, scopes, roles, demo users)
public/
  index.html, app.js, styles.css  Web UI using OAuth 2.1 Authorization Code + PKCE
tests/
  conftest.py, test_api.py, test_mcp.py  30 automated pytest cases
docker-compose.yml  Local Keycloak 26.0 container
```
