"""Request protection for the REST API: key-guess lockout, write rate limit,
request-size cap and browser security headers.

Counters are in memory, per process. That is enough for one local server; behind
several workers or a proxy, move them to the proxy or a shared store.
"""

import json
import threading
import time
from collections import defaultdict, deque

MAX_BODY_BYTES = 64 * 1024

FAILED_KEY_LIMIT = 5          # wrong keys allowed ...
FAILED_KEY_WINDOW = 15 * 60   # ... per 15 minutes, then locked out for the rest of the window
WRITES_PER_MINUTE = 60

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy",
     b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
     b"connect-src 'self' http://localhost:8080 http://127.0.0.1:8080; "
     b"object-src 'none'; base-uri 'none'; form-action 'self' http://localhost:8080 http://127.0.0.1:8080; "
     b"frame-ancestors 'none'"),
]


class SlidingWindow:
    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, q: deque, now: float) -> None:
        while q and now - q[0] > self.window:
            q.popleft()

    def full(self, client: str) -> bool:
        with self._lock:
            q = self._hits[client]
            self._trim(q, time.monotonic())
            return len(q) >= self.limit

    def hit(self, client: str) -> None:
        with self._lock:
            q = self._hits[client]
            now = time.monotonic()
            self._trim(q, now)
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


failed_keys = SlidingWindow(FAILED_KEY_LIMIT, FAILED_KEY_WINDOW)
writes = SlidingWindow(WRITES_PER_MINUTE, 60)


def reset_limits() -> None:
    """Clear all counters (used by tests)."""
    failed_keys.reset()
    writes.reset()


class BodySizeLimit:
    """Reject bodies over MAX_BODY_BYTES with 413 before they are parsed, chunked uploads included."""

    def __init__(self, app, max_bytes: int = MAX_BODY_BYTES):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        length = dict(scope["headers"]).get(b"content-length")
        if length is not None and length.isdigit() and int(length) > self.max_bytes:
            return await _send_json(send, 413, {"error": f"Request body too large (max {self.max_bytes // 1024} KB)"})

        # No (or a lying) Content-Length: count while streaming. Once over the cap, stop reading,
        # hand the app an empty end-of-body, drop whatever it answers and send 413 instead.
        received = 0
        too_big = False

        async def limited_receive():
            nonlocal received, too_big
            if too_big:
                return {"type": "http.request", "body": b"", "more_body": False}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    too_big = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        async def guarded_send(message):
            if not too_big:
                await send(message)

        await self.app(scope, limited_receive, guarded_send)
        if too_big:
            await _send_json(send, 413, {"error": f"Request body too large (max {self.max_bytes // 1024} KB)"})


class SecurityHeaders:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def add_headers(message):
            if message["type"] == "http.response.start":
                existing = {k.lower() for k, _ in message.get("headers", [])}
                message.setdefault("headers", [])
                message["headers"] = list(message["headers"]) + [h for h in SECURITY_HEADERS if h[0] not in existing]
            await send(message)

        await self.app(scope, receive, add_headers)


async def _send_json(send, status: int, body: dict) -> None:
    data = json.dumps(body).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode()),
                            *SECURITY_HEADERS]})
    await send({"type": "http.response.body", "body": data})
