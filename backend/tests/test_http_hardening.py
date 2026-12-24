"""HTTP hardening: security headers/CSP, request IDs, body limits, rate limits."""
from __future__ import annotations

import asyncio
import json

import pytest

from config import settings
from middleware import rate_limiter
from main import app


def test_security_headers_on_console_and_api(client):
    console = client.get("/")
    assert console.status_code == 200
    headers = console.headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cross-origin-opener-policy"] == "same-origin"
    assert "camera=()" in headers["permissions-policy"]
    assert "no-store" in headers["cache-control"]
    csp = headers["content-security-policy"]
    for directive in (
        "default-src 'self'", "script-src 'self'", "style-src 'self'",
        "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'",
    ):
        assert directive in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert headers["x-request-id"]

    api = client.get("/health/live")
    assert api.status_code == 200
    assert api.headers["x-content-type-options"] == "nosniff"
    assert api.headers["content-security-policy"] == csp
    assert api.headers["cache-control"] == "no-store"

    # Static assets carry the CSP but are allowed to be cached.
    css = client.get("/static/css/app.css")
    assert css.status_code == 200
    assert css.headers["content-security-policy"] == csp
    assert "no-store" not in css.headers.get("cache-control", "")


def test_docs_are_left_out_of_strict_csp_while_other_headers_remain(client):
    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "content-security-policy" not in docs.headers
    assert docs.headers["x-content-type-options"] == "nosniff"
    assert docs.headers["x-frame-options"] == "DENY"
    assert docs.headers["cache-control"] == "no-store"


def test_request_id_is_echoed_when_valid_and_replaced_when_not(client):
    valid = client.get("/health/live", headers={"X-Request-ID": "trace-abc_123.4"})
    assert valid.headers["x-request-id"] == "trace-abc_123.4"

    for bad in ("has spaces", "semi;colon", "x" * 80, "<script>"):
        resp = client.get("/health/live", headers={"X-Request-ID": bad})
        rid = resp.headers["x-request-id"]
        assert rid != bad
        assert len(rid) == 16 and all(c in "0123456789abcdef" for c in rid)

    # The request ID on error responses matches the header.
    denied = client.post("/gateway/action", json={"tool": "get_customer", "arguments": {}})
    assert denied.status_code == 401
    assert denied.headers["x-request-id"]
    assert denied.headers["content-security-policy"]


def test_login_rate_limit_returns_429_with_retry_after(client):
    settings.rate_limit_login = 2
    rate_limiter.reset()
    first = client.post("/auth/login", json={"api_key": "wrong-key-one"})
    second = client.post("/auth/login", json={"api_key": "wrong-key-two"})
    assert first.status_code == second.status_code == 401

    blocked = client.post("/auth/login", json={"api_key": "wrong-key-three"})
    assert blocked.status_code == 429
    body = blocked.json()
    assert "Too many requests" in body["detail"]
    assert body["request_id"] == blocked.headers["x-request-id"]
    retry_after = int(blocked.headers["retry-after"])
    assert 1 <= retry_after <= 61

    # Other endpoints are unaffected by the login bucket.
    assert client.get("/health/live").status_code == 200

    # Re-enabling (resetting) the limiter restores access for a valid key would-be request.
    rate_limiter.reset()
    assert client.post("/auth/login", json={"api_key": "wrong-key-four"}).status_code == 401


def test_chat_rate_limit_is_per_client_ip(client):
    settings.rate_limit_chat = 2
    rate_limiter.reset()
    for _ in range(2):
        resp = client.post("/chat/session", json={"customer_id": "cust-4821"})
        assert resp.status_code == 200
    blocked = client.post("/chat/session", json={"customer_id": "cust-4821"})
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"]
    assert client.get("/health/live").status_code == 200


def test_gateway_rate_limit_is_per_agent_credential(client, gateway_call, cs_headers, finance_headers, admin):
    settings.rate_limit_gateway = 2
    rate_limiter.reset()

    for _ in range(2):
        ok = gateway_call(finance_headers, "get_invoice", {"invoice_id": "inv-2002"})
        assert ok.status_code == 200, ok.text
    limited = gateway_call(finance_headers, "get_invoice", {"invoice_id": "inv-2002"})
    assert limited.status_code == 429
    assert "Too many requests" in limited.json()["detail"]

    # A different credential has its own bucket.
    other = gateway_call(cs_headers, "get_customer", {"customer_id": "cust-4821"})
    assert other.status_code == 200
    assert other.json()["decision"] == "ALLOW"

    # Disabling the limiter bypasses the exhausted bucket entirely.
    settings.rate_limit_enabled = False
    unrestricted = gateway_call(finance_headers, "get_invoice", {"invoice_id": "inv-2002"})
    assert unrestricted.status_code == 200

    # Admin write bucket is separate and unaffected by gateway limits.
    settings.rate_limit_enabled = True
    settings.rate_limit_writes = 1
    rate_limiter.reset()
    assert client.post("/system/kill-switch", json={"enabled": False}, headers=admin).status_code == 200
    assert client.post("/system/kill-switch", json={"enabled": False}, headers=admin).status_code == 429


def test_declared_body_size_limit_returns_413(client):
    settings.max_body_bytes = 512
    rate_limiter.reset()
    oversized = {"api_key": "k" * 2000}
    resp = client.post("/auth/login", json=oversized)
    assert resp.status_code == 413
    body = resp.json()
    assert body["detail"] == "Request body too large."
    assert body["request_id"] == resp.headers["x-request-id"]

    # Small bodies still reach validation.
    small = client.post("/auth/login", json={"api_key": "short"})
    assert small.status_code == 422


def test_actual_chunked_body_size_is_enforced_without_content_length():
    settings.max_body_bytes = 1024
    settings.rate_limit_enabled = False
    rate_limiter.reset()

    payload = json.dumps({"customer_id": "cust-4821", "message": "x" * 5000}).encode()
    chunks = [payload[:600], payload[600:]]
    sent: list[dict] = []
    started = {"status": None}

    async def receive():
        if chunks:
            return {"type": "http.request", "body": chunks.pop(0), "more_body": bool(chunks)}
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            started["status"] = message["status"]
        sent.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": "/chat/session", "raw_path": b"/chat/session",
        "query_string": b"", "root_path": "",
        "headers": [(b"content-type", b"application/json"), (b"host", b"testserver")],
        "client": ("127.0.0.1", 55555), "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))

    assert started["status"] == 413
    body = json.loads(b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"))
    assert body["detail"] == "Request body too large."


def test_unhandled_exception_returns_safe_500_json():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from middleware import SecurityMiddleware

    probe = FastAPI()
    probe.add_middleware(SecurityMiddleware)

    @probe.get("/explode")
    def explode():
        raise RuntimeError("sensitive internal detail should not leak")

    settings.rate_limit_enabled = False
    with TestClient(probe, raise_server_exceptions=False) as probe_client:
        resp = probe_client.get("/explode", headers={"X-Request-ID": "probe-500"})
    assert resp.status_code == 500
    assert resp.headers["x-request-id"] == "probe-500"
    assert resp.headers["x-content-type-options"] == "nosniff"
    body = resp.json()
    assert body["detail"] == "Internal server error."
    assert body["request_id"] == "probe-500"
    assert "sensitive" not in resp.text
