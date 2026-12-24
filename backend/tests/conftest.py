"""Shared pytest fixtures for the AgentGuard test suite.

The suite runs against isolated temporary SQLite databases (control plane and
company database). Every environment variable is set *before* any backend
module is imported, so ``config.settings``, the SQLAlchemy engine, and the
company database all bind to the temporary files.

Each test starts from a freshly re-seeded control plane, a reset protected
company database, cleared rate-limit buckets, and default runtime settings, so
tests are fully order-independent.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile

BACKEND_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_TMP_DIR = pathlib.Path(tempfile.mkdtemp(prefix="agentguard-tests-"))

os.environ.update({
    "APP_ENV": "test",
    "DATABASE_URL": "sqlite:///" + (_TMP_DIR / "control_plane.db").as_posix(),
    "COMPANY_DATABASE_URL": "sqlite:///" + (_TMP_DIR / "company.db").as_posix(),
    "SEEDED_KEYS_FILE": str(_TMP_DIR / "seeded_keys.json"),
    "AGENTGUARD_SECRET": "test-only-secret-0123456789abcdef0123456789abcdef",
    "AUTO_SEED": "false",
    "LOG_LEVEL": "CRITICAL",
    "DOCS_ENABLED": "true",
    "CORS_ORIGINS": "",
    "RATE_LIMIT_ENABLED": "true",
    "FEATHERLESS_API_KEY": "",
    "ANTHROPIC_API_KEY": "",
    "LLM_PROVIDER": "auto",
})

import pytest  # noqa: E402
from sqlalchemy import text  # noqa: E402

import company_database  # noqa: E402
import llm_providers  # noqa: E402
import seed as seed_module  # noqa: E402
from config import settings  # noqa: E402
from database import SessionLocal, engine, init_db  # noqa: E402
from main import app  # noqa: E402
from middleware import rate_limiter  # noqa: E402

_BASE_SETTINGS = dict(vars(settings))

# Children before parents so foreign keys (PRAGMA foreign_keys=ON) are satisfied.
_DELETE_ORDER = (
    "policy_evaluations",
    "risk_assessments",
    "approval_requests",
    "action_requests",
    "policies",
    "agent_credentials",
    "agents",
    "admin_sessions",
    "users",
    "audit_events",
    "security_alerts",
    "system_settings",
    "tools",
)


@pytest.fixture(scope="session", autouse=True)
def _schema():
    init_db()
    company_database.init_company_db(force_reseed=True)
    yield
    engine.dispose()


@pytest.fixture(autouse=True)
def clean_state(_schema):
    """Reset every piece of shared state before each test."""
    # Settings mutated by tests (rate limits, body limit, ...).
    for key, value in _BASE_SETTINGS.items():
        setattr(settings, key, value)

    rate_limiter.reset()
    llm_providers.reset_runtime_config()
    for breaker in llm_providers._breakers.values():
        breaker.record_success()

    db = SessionLocal()
    try:
        for table in _DELETE_ORDER:
            db.execute(text(f"DELETE FROM {table}"))
        db.commit()
    finally:
        db.close()

    seed_module.seed()
    company_database.reset_company_db()
    yield


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    # Entering the context manager would run the lifespan (auto-seed, WS loop);
    # the suite manages schema/seed explicitly instead.
    test_client = TestClient(app)
    try:
        yield test_client
    finally:
        test_client.close()


@pytest.fixture
def db(clean_state):
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def keys(clean_state) -> dict:
    return json.loads(pathlib.Path(settings.seeded_keys_file).read_text(encoding="utf-8"))


def _bearer(raw_key: str) -> dict:
    return {"Authorization": f"Bearer {raw_key}"}


@pytest.fixture
def admin(keys) -> dict:
    return _bearer(keys["operators"]["admin"])


@pytest.fixture
def approver(keys) -> dict:
    return _bearer(keys["operators"]["approver"])


@pytest.fixture
def auditor(keys) -> dict:
    return _bearer(keys["operators"]["auditor"])


@pytest.fixture
def cs_key(keys) -> str:
    return keys["CustomerSupportAgent"]


@pytest.fixture
def finance_key(keys) -> str:
    return keys["FinanceAgent"]


@pytest.fixture
def devops_key(keys) -> str:
    return keys["DevOpsAgent"]


@pytest.fixture
def cs_headers(keys) -> dict:
    return _bearer(keys["CustomerSupportAgent"])


@pytest.fixture
def finance_headers(keys) -> dict:
    return _bearer(keys["FinanceAgent"])


@pytest.fixture
def devops_headers(keys) -> dict:
    return _bearer(keys["DevOpsAgent"])


@pytest.fixture
def agent_ids(db) -> dict:
    from models import Agent

    return {agent.name: agent.id for agent in db.query(Agent).all()}


@pytest.fixture
def gateway_call(client):
    """Call POST /gateway/action with an agent's Authorization header."""

    def _call(headers, tool, arguments=None, *, context=None, user_id="", agent_id=""):
        payload = {
            "tool": tool,
            "arguments": arguments if arguments is not None else {},
            "context": context or {},
            "user_id": user_id,
            "agent_id": agent_id,
        }
        return client.post("/gateway/action", json=payload, headers=headers)

    return _call


@pytest.fixture
def pending_approval(client, gateway_call, cs_headers, approver):
    """Create a large-refund approval request and return (gateway_response, approval)."""

    def _make(amount=6000, customer_id="cust-4821", reason="Customer reports a lost package"):
        response = gateway_call(
            cs_headers,
            "refund_customer",
            {"customer_id": customer_id, "amount": amount, "currency": "INR", "reason": reason},
            context={"reason": "Large refund request"},
        )
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["decision"] == "REQUIRE_APPROVAL", data
        assert data["approval_id"]
        detail = client.get(f"/approvals/{data['approval_id']}", headers=approver)
        assert detail.status_code == 200
        return data, detail.json()

    return _make
