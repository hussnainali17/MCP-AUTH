"""SQLite product store, shared by the REST API and the MCP server.

Both run as separate processes on the same database file. SQLite (WAL mode,
busy timeout, one transaction per write) keeps their writes from clobbering
each other, which the old JSON file could not do across processes.

Prices are stored as whole paise (integers) so money never drifts.
Names are unique per category, ignoring case.
"""

import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_FILE = Path(__file__).parent / "data" / "products.db"

SEED = [
    {"name": "Wireless Mouse", "category": "Electronics", "price": 799, "stock": 120, "description": "Ergonomic 2.4GHz wireless mouse."},
    {"name": "Mechanical Keyboard", "category": "Electronics", "price": 3499, "stock": 45, "description": "Hot-swappable, brown switches."},
    {"name": "Cotton T-Shirt", "category": "Clothing", "price": 499, "stock": 300, "description": "100% cotton, regular fit."},
    {"name": "Steel Water Bottle", "category": "Home", "price": 649, "stock": 80, "description": "Insulated, 1 litre."},
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS products (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    category     TEXT NOT NULL,
    price_paise  INTEGER NOT NULL CHECK (price_paise > 0),
    stock        INTEGER NOT NULL CHECK (stock >= 0),
    description  TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    name_key     TEXT NOT NULL,
    category_key TEXT NOT NULL,
    UNIQUE (name_key, category_key)
);
CREATE INDEX IF NOT EXISTS idx_products_category ON products (category_key);
"""


class DuplicateProductError(Exception):
    """A product with this name already exists in this category."""


def db_file() -> Path:
    # Read on every call so tests can point DATA_FILE at a temp file.
    return Path(os.environ.get("DATA_FILE") or DEFAULT_DB_FILE)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _key(text: str) -> str:
    return " ".join(text.casefold().split())


@contextmanager
def _connect(write: bool = False):
    path = db_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA journal_mode = WAL")
        _init(conn)
        if write:
            conn.execute("BEGIN IMMEDIATE")  # take the write lock up front: no lost updates
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        else:
            yield conn
    finally:
        conn.close()


def _init(conn: sqlite3.Connection) -> None:
    if conn.execute("PRAGMA user_version").fetchone()[0] >= 1:
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        if conn.execute("PRAGMA user_version").fetchone()[0] < 1:  # re-check under the lock
            for stmt in filter(str.strip, SCHEMA.split(";")):
                conn.execute(stmt)
            for p in SEED:
                _insert(conn, p)
            conn.execute("PRAGMA user_version = 1")
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def _to_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"], "name": row["name"], "category": row["category"],
        "price": row["price_paise"] / 100, "stock": row["stock"], "description": row["description"],
        "createdAt": row["created_at"], "updatedAt": row["updated_at"],
    }


def _canonical_category(conn: sqlite3.Connection, category: str) -> str:
    """Reuse the existing spelling, so 'electronics' joins 'Electronics'."""
    row = conn.execute("SELECT category FROM products WHERE category_key = ? LIMIT 1", (_key(category),)).fetchone()
    return row["category"] if row else category


def _insert(conn: sqlite3.Connection, data: dict) -> str:
    pid, now = str(uuid.uuid4()), _now()
    category = _canonical_category(conn, data["category"])
    try:
        conn.execute(
            "INSERT INTO products (id, name, category, price_paise, stock, description, created_at, updated_at, name_key, category_key)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, data["name"], category, round(data["price"] * 100), data["stock"], data.get("description", ""),
             now, now, _key(data["name"]), _key(category)),
        )
    except sqlite3.IntegrityError as exc:
        raise DuplicateProductError(f"A product named {data['name']!r} already exists in {category!r}") from exc
    return pid


def _get(conn: sqlite3.Connection, product_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    return _to_dict(row) if row else None


def _where(search: str | None, category: str | None) -> tuple[str, list]:
    clauses, args = [], []
    if category:
        clauses.append("category_key = ?")
        args.append(_key(category))
    if search:
        # instr() instead of LIKE so % and _ in the search are literal.
        clauses.append("(instr(lower(name), ?) > 0 OR instr(lower(description), ?) > 0)")
        args += [search.lower(), search.lower()]
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", args


def list_products(search: str | None = None, category: str | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
    where, args = _where(search, category)
    with _connect() as conn:
        rows = conn.execute(f"SELECT * FROM products{where} ORDER BY created_at, rowid LIMIT ? OFFSET ?", [*args, limit, offset])
        return [_to_dict(r) for r in rows]


def count_products(search: str | None = None, category: str | None = None) -> int:
    where, args = _where(search, category)
    with _connect() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM products{where}", args).fetchone()[0]


def get_product(product_id: str) -> dict | None:
    with _connect() as conn:
        return _get(conn, product_id)


def create_product(data: dict) -> dict:
    with _connect(write=True) as conn:
        return _get(conn, _insert(conn, data))


def update_product(product_id: str, changes: dict) -> dict | None:
    with _connect(write=True) as conn:
        current = _get(conn, product_id)
        if current is None:
            return None
        merged = {**current, **changes}
        category = _canonical_category(conn, merged["category"]) if "category" in changes else current["category"]
        try:
            conn.execute(
                "UPDATE products SET name = ?, category = ?, price_paise = ?, stock = ?, description = ?, updated_at = ?,"
                " name_key = ?, category_key = ? WHERE id = ?",
                (merged["name"], category, round(merged["price"] * 100), merged["stock"], merged["description"], _now(),
                 _key(merged["name"]), _key(category), product_id),
            )
        except sqlite3.IntegrityError as exc:
            raise DuplicateProductError(f"A product named {merged['name']!r} already exists in {category!r}") from exc
        return _get(conn, product_id)


def delete_product(product_id: str) -> dict | None:
    with _connect(write=True) as conn:
        product = _get(conn, product_id)
        if product:
            conn.execute("DELETE FROM products WHERE id = ?", (product_id,))
        return product
