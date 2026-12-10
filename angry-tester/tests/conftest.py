"""Angry Tester fixtures. Every test runs against a throwaway JSON file in a temp dir,
never the real backend/data/products.json."""

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TEST_KEY = "angry-admin-key-0123456789"     # ADMIN_KEY (16+ chars, as the app now requires)
EDITOR_KEY = "angry-editor-key-0123456789"


@pytest.fixture(autouse=True)
def data_file(tmp_path, monkeypatch):
    from backend.security import reset_limits

    path = tmp_path / "products.db"
    monkeypatch.setenv("DATA_FILE", str(path))
    monkeypatch.setenv("ADMIN_KEY", TEST_KEY)
    monkeypatch.setenv("EDITOR_KEY", EDITOR_KEY)
    reset_limits()
    return path


@pytest.fixture
def api():
    """Authenticated editor (writes now need a key). Returns 500s as responses instead of raising."""
    from backend.api import app

    return TestClient(app, raise_server_exceptions=False, headers={"X-Api-Key": EDITOR_KEY})


@pytest.fixture
def anon():
    """Anonymous attacker: no credentials at all."""
    from backend.api import app

    return TestClient(app, raise_server_exceptions=False)


def human(answer: bool):
    """MCP elicitation callback playing the human who answers the delete confirmation."""
    from mcp.types import ElicitResult

    async def callback(context, params):
        return ElicitResult(action="accept", content={"confirm": answer})
    return callback


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def mcp_server():
    from backend.mcp_server import mcp

    return mcp


VALID = {"name": "Angry Pen", "category": "Stationery", "price": 10, "stock": 5, "description": "canary"}


def first_id(api) -> str:
    return api.get("/api/products").json()[0]["id"]


def mcp_data(result):
    assert not result.is_error, result.content[0].text
    data = result.structured_content
    return data["result"] if set(data) == {"result"} else data


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = 20) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise TimeoutError(f"port {port} never opened")


def start(args: list[str], env: dict) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, *args], cwd=PROJECT_ROOT, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def products_of(listing) -> list:
    """MCP list_products now returns a page object."""
    return listing["products"] if isinstance(listing, dict) and "products" in listing else listing
