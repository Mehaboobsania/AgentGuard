"""
HTTP hardening middleware: request IDs, security headers, body-size limits,
sliding-window rate limiting, and structured access logging.

Written as a pure ASGI middleware so it adds negligible overhead and works
transparently with sync and async endpoints (and passes WebSocket scopes
through untouched).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Optional

from starlette.datastructures import Headers, MutableHeaders

from config import settings
from logging_config import request_id_var

logger = logging.getLogger("agentguard.request")

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LLM_PATHS = {"/agent/run", "/policies/assist", "/security/analyze-prompt", "/llm/test"}
_ANALYZE_RE = re.compile(r"^/actions/[^/]+/analyze$")
_DOCS_PATHS = {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self' ws: wss:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def hardened_headers(path: str, request_id: str) -> list[tuple[str, str]]:
    """Security headers applied to every HTTP response, including errors the
    middleware itself generates (429 / 413 / 500)."""
    headers = [
        ("X-Request-ID", request_id),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
    ]
    if path not in _DOCS_PATHS:
        headers.append(("Content-Security-Policy", CSP))
    if not path.startswith("/static"):
        headers.append(("Cache-Control", "no-store"))
    return headers


async def _send_json(send, status_code: int, payload: dict, extra_headers: Optional[list] = None) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii"))]
    for key, value in extra_headers or []:
        headers.append((key.encode("latin-1"), value.encode("latin-1")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class RateLimiter:
    """In-process sliding-window limiter (per worker).

    For multi-worker / multi-instance deployments put a shared limiter (Redis,
    API gateway, ingress) in front; this one still protects single-process
    deployments and development.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            queue = self._hits[key]
            while queue and queue[0] <= cutoff:
                queue.popleft()
            if len(queue) >= limit:
                retry_after = max(1, int(window_seconds - (now - queue[0])) + 1)
                return False, retry_after
            queue.append(now)
            if len(self._hits) > 5000:
                for stale_key in [k for k, q in self._hits.items() if not q or q[-1] <= cutoff][:1000]:
                    self._hits.pop(stale_key, None)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()


def _bucket_for(method: str, path: str, headers: Headers, client_ip: str) -> Optional[tuple[str, int]]:
    """Return (limiter_key, limit) or None when the request is not rate limited."""
    if not settings.rate_limit_enabled:
        return None
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        identity = "key:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
    else:
        identity = "ip:" + client_ip

    if method == "POST" and path == "/auth/login":
        return f"login:{client_ip}", settings.rate_limit_login
    if path in ("/chat/message", "/chat/session"):
        return f"chat:{client_ip}", settings.rate_limit_chat
    if path == "/gateway/action":
        return f"gateway:{identity}", settings.rate_limit_gateway
    if (method == "POST" and (path in _LLM_PATHS or _ANALYZE_RE.match(path))):
        return f"llm:{identity}", settings.rate_limit_llm
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        return f"writes:{identity}", settings.rate_limit_writes
    return f"default:{identity}", settings.rate_limit_default


async def _send_json(send, status_code: int, payload: dict, extra_headers: Optional[list] = None) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii"))]
    for key, value in extra_headers or []:
        headers.append((key.encode("latin-1"), value.encode("latin-1")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class SecurityMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        started_at = time.perf_counter()
        headers = Headers(scope=scope)
        method = scope.get("method", "GET").upper()
        path = scope.get("path", "")
        client = scope.get("client") or ("unknown", 0)
        client_ip = str(client[0]) if client else "unknown"

        incoming_id = headers.get("x-request-id", "")
        request_id = incoming_id if _REQUEST_ID_RE.match(incoming_id or "") else uuid.uuid4().hex[:16]
        request_id_var.set(request_id)
        scope.setdefault("state", {})["request_id"] = request_id

        response_meta = {"status": 500, "started": False}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                response_meta["status"] = message["status"]
                response_meta["started"] = True
                mutable = MutableHeaders(scope=message)
                for key, value in hardened_headers(path, request_id):
                    if key == "Cache-Control":
                        mutable.setdefault(key, value)
                    else:
                        mutable[key] = value
            await send(message)

        async def reject(status_code: int, detail: str, extra: Optional[list] = None) -> None:
            headers = hardened_headers(path, request_id) + list(extra or [])
            await _send_json(
                send, status_code, {"detail": detail, "request_id": request_id}, headers,
            )

        # --- Rate limiting -------------------------------------------------
        bucket = _bucket_for(method, path, headers, client_ip)
        if bucket is not None:
            key, limit = bucket
            allowed, retry_after = rate_limiter.check(key, limit)
            if not allowed:
                logger.warning("Rate limit exceeded for %s %s", method, path)
                await reject(
                    429, "Too many requests -- please slow down and retry shortly.",
                    [("Retry-After", str(retry_after))],
                )
                return

        # --- Body size (declared) -----------------------------------------
        declared_length = headers.get("content-length")
        if declared_length:
            try:
                if int(declared_length) > settings.max_body_bytes:
                    await reject(413, "Request body too large.")
                    return
            except ValueError:
                pass

        # --- Body size (actual bytes, catches chunked bodies) --------------
        # Buffer the request body up to the cap before handing it to the app.
        # FastAPI converts exceptions raised while parsing the body into a
        # generic 400, so the limit must be enforced *before* parsing.
        max_bytes = settings.max_body_bytes
        disconnect_early = False
        chunks: list[bytes] = []
        received = 0
        expects_body = (
            method in ("POST", "PUT", "PATCH", "DELETE")
            or declared_length is not None
            or bool(headers.get("transfer-encoding"))
        )
        if expects_body:
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    disconnect_early = True
                    break
                if message["type"] != "http.request":
                    continue
                chunk = message.get("body") or b""
                received += len(chunk)
                if received > max_bytes:
                    logger.warning("Request body exceeded %s bytes for %s %s", max_bytes, method, path)
                    await reject(413, "Request body too large.")
                    return
                chunks.append(chunk)
                if not message.get("more_body", False):
                    break

        buffered_body = b"".join(chunks)
        replay_done = False

        async def replay_receive():
            nonlocal replay_done
            if disconnect_early:
                return {"type": "http.disconnect"}
            if not replay_done:
                replay_done = True
                return {"type": "http.request", "body": buffered_body, "more_body": False}
            return await receive()

        try:
            await self.app(scope, replay_receive, send_wrapper)
        except Exception:
            logger.exception("Unhandled error while processing %s %s", method, path)
            if not response_meta["started"]:
                await reject(500, "Internal server error.")
        finally:
            duration_ms = round((time.perf_counter() - started_at) * 1000, 2)
            log = logger.info if response_meta["status"] < 500 else logger.error
            log(
                "%s %s -> %s (%.1f ms)",
                method, path, response_meta["status"], duration_ms,
                extra={"extra_fields": {
                    "method": method, "path": path, "status": response_meta["status"],
                    "duration_ms": duration_ms, "client": client_ip,
                }},
            )
