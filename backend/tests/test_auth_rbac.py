"""Authentication, session management, RBAC, and credential lifecycle tests."""
from __future__ import annotations

import datetime as dt

import pytest

from models import AgentCredential, User, now

READER_ROUTES = [
    "/agents",
    "/policies",
    "/approvals",
    "/audit-events",
    "/audit-events/verify",
    "/alerts",
    "/system/status",
    "/system/metrics",
    "/tools",
    "/actions",
    "/company/overview",
    "/llm/models",
    "/llm/config",
    "/customers/cust-4821",
]


# ---------------------------------------------------------------------------
# Health / public surface
# ---------------------------------------------------------------------------
def test_health_endpoints_are_public(client):
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"
    assert live.json()["service"] == "AgentGuard"

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    body = ready.json()
    assert body["status"] == "ready"
    assert body["checks"] == {"database": "ok", "company_database": "ok"}


def test_protected_routes_require_authentication(client):
    for path in READER_ROUTES + ["/system/settings", "/auth/me"]:
        resp = client.get(path)
        assert resp.status_code == 401, f"{path} returned {resp.status_code}"
    assert client.post("/gateway/action", json={"tool": "get_customer", "arguments": {}}).status_code == 401
    assert client.post("/agent/run", json={"instruction": "hello"}).status_code == 401
    assert client.post("/policies", json={"name": "x", "tool": "get_customer", "effect": "ALLOW"}).status_code == 401


# ---------------------------------------------------------------------------
# Operator login / sessions
# ---------------------------------------------------------------------------
def test_login_sets_httponly_cookie_and_me_works(client, keys):
    resp = client.post("/auth/login", json={"api_key": keys["operators"]["admin"]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["user"]["role"] == "admin"
    assert body["user"]["name"] == "Admin"
    assert "api_key" not in body["user"]

    set_cookie = resp.headers.get("set-cookie", "").lower()
    assert "ag_session=" in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    assert client.cookies.get("ag_session")

    me = client.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["role"] == "admin"
    assert me.json()["user"]["key_prefix"]


def test_login_rejects_wrong_key_and_unknown_user(client):
    resp = client.post("/auth/login", json={"api_key": "definitely-not-valid-key"})
    assert resp.status_code == 401
    assert "ag_session" not in resp.cookies


def test_login_validation_requires_minimum_length(client):
    resp = client.post("/auth/login", json={"api_key": "short"})
    assert resp.status_code == 422
    assert resp.json()["detail"] == "Request validation failed"


def test_bearer_operator_key_accepted_for_api_clients(client, keys):
    resp = client.get("/auth/me", headers={"Authorization": f"Bearer {keys['operators']['auditor']}"})
    assert resp.status_code == 200
    user = resp.json()["user"]
    assert user["role"] == "auditor"
    assert user["name"] == "Compliance Auditor"


def test_invalid_bearer_token_rejected(client):
    resp = client.get("/auth/me", headers={"Authorization": "Bearer not-a-real-key"})
    assert resp.status_code == 401
    resp = client.get("/auth/me", headers={"Authorization": "Basic abc"})
    assert resp.status_code == 401


def test_seeded_operators_have_expected_roles(client, keys):
    expected = {"admin": "Admin", "approver": "Security Approver", "auditor": "Compliance Auditor"}
    for role, name in expected.items():
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {keys['operators'][role]}"})
        assert resp.status_code == 200
        assert resp.json()["user"]["role"] == role
        assert resp.json()["user"]["name"] == name


def test_logout_revokes_session_and_clears_cookie(client, keys):
    client.post("/auth/login", json={"api_key": keys["operators"]["approver"]})
    raw_session = client.cookies.get("ag_session")
    assert raw_session
    assert client.get("/auth/me").status_code == 200

    out = client.post("/auth/logout")
    assert out.status_code == 200
    assert out.json()["status"] == "signed_out"
    assert client.get("/auth/me").status_code == 401

    # Replaying the revoked cookie value must fail as well.
    client.cookies.set("ag_session", raw_session)
    replay = client.get("/auth/me")
    assert replay.status_code == 401
    assert "expired or invalid" in replay.json()["detail"].lower()


def test_logout_without_session_is_idempotent(client):
    resp = client.post("/auth/logout")
    assert resp.status_code == 200


def test_expired_session_rejected(client, keys, db):
    from models import AdminSession

    client.post("/auth/login", json={"api_key": keys["operators"]["admin"]})
    session = db.query(AdminSession).first()
    assert session is not None
    session.expires_at = now() - dt.timedelta(seconds=5)
    db.commit()
    assert client.get("/auth/me").status_code == 401


def test_deactivated_operator_cannot_login_or_use_bearer(client, keys, db):
    user = db.query(User).filter(User.name == "Compliance Auditor").first()
    user.is_active = False
    db.commit()

    login = client.post("/auth/login", json={"api_key": keys["operators"]["auditor"]})
    assert login.status_code == 401
    bearer = client.get("/auth/me", headers={"Authorization": f"Bearer {keys['operators']['auditor']}"})
    assert bearer.status_code == 401


# ---------------------------------------------------------------------------
# Role-based access control
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["admin", "approver", "auditor"])
def test_all_operator_roles_can_read(client, keys, role):
    headers = {"Authorization": f"Bearer {keys['operators'][role]}"}
    for path in READER_ROUTES:
        resp = client.get(path, headers=headers)
        assert resp.status_code == 200, f"{role} GET {path} -> {resp.status_code}: {resp.text}"


def test_auditor_is_read_only(client, auditor):
    denied = [
        ("post", "/agents", {"name": "NewAgent", "permissions": []}),
        ("post", "/policies", {"name": "Test policy", "tool": "get_customer", "effect": "ALLOW"}),
        ("patch", "/policies/pol_x", {"enabled": False}),
        ("delete", "/policies/pol_x", None),
        ("post", "/system/kill-switch", {"enabled": True}),
        ("patch", "/system/settings", {"approval_ttl_hours": 5}),
        ("post", "/llm/config", {"api_key": "sk-test"}),
        ("post", "/llm/test", {}),
        ("post", "/company/reset", None),
        ("post", "/policies/assist", {"instruction": "deny refunds"}),
        ("post", "/approvals/appr_missing/approve", {}),
        ("post", "/approvals/appr_missing/deny", {"reason": "no"}),
        ("post", "/alerts/alert_missing/acknowledge", None),
        ("post", "/agent/run", {"instruction": "hello"}),
        ("post", "/demo/run/1-normal-read", None),
        ("post", "/actions/act_missing/analyze", None),
    ]
    for method, path, body in denied:
        kwargs = {"headers": auditor}
        if body is not None:
            kwargs["json"] = body
        resp = getattr(client, method)(path, **kwargs)
        assert resp.status_code == 403, f"auditor {method.upper()} {path} -> {resp.status_code}"

    # Admin-only reads
    assert client.get("/system/settings", headers=auditor).status_code == 403


def test_approver_cannot_manage_agents_policies_or_settings(client, approver):
    denied = [
        ("post", "/agents", {"name": "ApproverAgent", "permissions": []}),
        ("patch", "/agents/agent_x", {"status": "DISABLED"}),
        ("post", "/agents/agent_x/credentials", {"label": "x"}),
        ("post", "/policies", {"name": "Approver policy", "tool": "get_customer", "effect": "ALLOW"}),
        ("patch", "/policies/pol_x", {"enabled": False}),
        ("delete", "/policies/pol_x", None),
        ("post", "/system/kill-switch", {"enabled": True}),
        ("patch", "/system/settings", {"approval_ttl_hours": 5}),
        ("post", "/llm/config", {"api_key": "sk-test"}),
        ("post", "/llm/test", {}),
        ("post", "/company/reset", None),
        ("post", "/policies/assist", {"instruction": "deny refunds"}),
    ]
    for method, path, body in denied:
        kwargs = {"headers": approver}
        if body is not None:
            kwargs["json"] = body
        resp = getattr(client, method)(path, **kwargs)
        assert resp.status_code == 403, f"approver {method.upper()} {path} -> {resp.status_code}"
    assert client.get("/system/settings", headers=approver).status_code == 403


def test_admin_can_read_settings(client, admin):
    resp = client.get("/system/settings", headers=admin)
    assert resp.status_code == 200
    assert "rate_limits" in resp.json()


# ---------------------------------------------------------------------------
# Agent credentials
# ---------------------------------------------------------------------------
def test_agent_key_cannot_be_used_as_operator_and_vice_versa(client, cs_headers, admin):
    assert client.get("/agents", headers=cs_headers).status_code == 401
    assert client.get("/auth/me", headers=cs_headers).status_code == 401
    resp = client.post(
        "/gateway/action", json={"tool": "get_customer", "arguments": {"customer_id": "cust-4821"}}, headers=admin,
    )
    assert resp.status_code == 401


def test_gateway_rejects_mismatched_agent_id_in_body(client, cs_headers, agent_ids):
    resp = client.post(
        "/gateway/action",
        json={"agent_id": agent_ids["FinanceAgent"], "tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers=cs_headers,
    )
    assert resp.status_code == 403
    assert "does not match" in resp.json()["detail"]

    ok = client.post(
        "/gateway/action",
        json={"agent_id": "CustomerSupportAgent", "tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers=cs_headers,
    )
    assert ok.status_code == 200
    assert ok.json()["decision"] == "ALLOW"


def test_agent_key_must_be_well_formed(client):
    for header in ("", "Bearer", "Bearer ", "Token abc", "Bearer wrong-key"):
        headers = {"Authorization": header} if header else {}
        resp = client.post("/gateway/action", json={"tool": "get_customer", "arguments": {}}, headers=headers)
        assert resp.status_code == 401, header


def test_issue_use_and_revoke_agent_credential(client, admin, agent_ids, cs_headers):
    created = client.post(
        f"/agents/{agent_ids['CustomerSupportAgent']}/credentials",
        json={"label": "ci-runner", "expires_in_days": 30},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["api_key"].startswith("ag_")
    assert body["key_prefix"] == body["api_key"][:12]
    cred_id = body["id"]

    new_headers = {"Authorization": f"Bearer {body['api_key']}"}
    call = lambda: client.post(  # noqa: E731
        "/gateway/action",
        json={"tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers=new_headers,
    )
    assert call().json()["decision"] == "ALLOW"

    # Agent detail lists credentials by prefix only -- never the raw key.
    detail = client.get(f"/agents/{agent_ids['CustomerSupportAgent']}", headers=admin)
    creds = detail.json()["credentials"]
    assert any(c["id"] == cred_id and c["label"] == "ci-runner" for c in creds)
    assert "api_key" not in detail.text

    revoked = client.post(
        f"/agents/{agent_ids['CustomerSupportAgent']}/credentials/{cred_id}/revoke", headers=admin,
    )
    assert revoked.status_code == 200
    assert revoked.json()["revoked"] is True
    assert call().status_code == 401

    # The original seeded credential still works.
    assert client.post(
        "/gateway/action",
        json={"tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers=cs_headers,
    ).status_code == 200


def test_revoke_unknown_credential_returns_404(client, admin, agent_ids):
    resp = client.post(
        f"/agents/{agent_ids['CustomerSupportAgent']}/credentials/cred_missing/revoke", headers=admin,
    )
    assert resp.status_code == 404


def test_expired_agent_credential_is_rejected(client, admin, db, agent_ids, cs_headers):
    created = client.post(
        f"/agents/{agent_ids['CustomerSupportAgent']}/credentials",
        json={"label": "short-lived", "expires_in_days": 1},
        headers=admin,
    )
    body = created.json()
    cred = db.query(AgentCredential).filter(AgentCredential.id == body["id"]).first()
    cred.expires_at = now() - dt.timedelta(seconds=10)
    db.commit()

    resp = client.post(
        "/gateway/action",
        json={"tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers={"Authorization": f"Bearer {body['api_key']}"},
    )
    assert resp.status_code == 401
    assert "expired" in resp.json()["detail"].lower()
    # Seed credential is unaffected
    assert client.post(
        "/gateway/action",
        json={"tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers=cs_headers,
    ).status_code == 200


def test_credential_limit_per_agent(client, admin, agent_ids):
    agent_id = agent_ids["CustomerSupportAgent"]
    # Seed already created one active credential; 9 more reach the limit of 10.
    for index in range(9):
        resp = client.post(f"/agents/{agent_id}/credentials", json={"label": f"key-{index}"}, headers=admin)
        assert resp.status_code == 201, resp.text
    over = client.post(f"/agents/{agent_id}/credentials", json={"label": "one-too-many"}, headers=admin)
    assert over.status_code == 409
    assert "limit" in over.json()["detail"].lower()


def test_agent_can_only_read_its_own_actions(client, cs_headers, finance_headers, auditor):
    call = client.post(
        "/gateway/action",
        json={"tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers=cs_headers,
    )
    action_id = call.json()["action_request_id"]

    own = client.get(f"/actions/{action_id}", headers=cs_headers)
    assert own.status_code == 200
    assert own.json()["explainability"]["policy"]["decision"] == "ALLOW"

    other_agent = client.get(f"/actions/{action_id}", headers=finance_headers)
    assert other_agent.status_code == 403
    assert client.get(f"/actions/{action_id}").status_code == 401
    assert client.get(f"/actions/{action_id}", headers=auditor).status_code == 200
    assert client.get("/actions/act_missing", headers=auditor).status_code == 404


# ---------------------------------------------------------------------------
# Agent inventory lifecycle
# ---------------------------------------------------------------------------
def test_create_agent_returns_one_time_key_and_validates_input(client, admin):
    resp = client.post(
        "/agents",
        json={
            "name": "BillingBot",
            "description": "Handles billing questions",
            "owner": "Finance",
            "permissions": ["invoice.read", "customer.read"],
            "risk_level": "medium",
        },
        headers=admin,
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["api_key"].startswith("ag_")
    assert body["credential_id"]

    duplicate = client.post("/agents", json={"name": "BillingBot", "permissions": []}, headers=admin)
    assert duplicate.status_code == 409

    bad_permission = client.post(
        "/agents", json={"name": "BadPermBot", "permissions": ["root.everything"]}, headers=admin,
    )
    assert bad_permission.status_code == 400
    assert "Unknown permission" in bad_permission.json()["detail"]

    bad_name = client.post(
        "/agents", json={"name": "<script>alert(1)</script>", "permissions": []}, headers=admin,
    )
    assert bad_name.status_code == 422

    bad_risk = client.post(
        "/agents", json={"name": "RiskyBot", "permissions": [], "risk_level": "EXTREME"}, headers=admin,
    )
    assert bad_risk.status_code == 400

    listed = client.get("/agents", headers=admin).json()
    assert any(a["name"] == "BillingBot" and a["kill_switch"] is False for a in listed)

    # The new key authenticates as the new agent
    me_action = client.post(
        "/gateway/action",
        json={"tool": "get_customer", "arguments": {"customer_id": "cust-4821"}},
        headers={"Authorization": f"Bearer {body['api_key']}"},
    )
    assert me_action.status_code == 200
    # No ALLOW policy exists for BillingBot -> default deny
    assert me_action.json()["decision"] == "DENY"


def test_update_agent_validation_and_audit(client, admin, agent_ids, auditor):
    agent_id = agent_ids["FinanceAgent"]
    bad = client.patch(f"/agents/{agent_id}", json={"status": "SLEEPING"}, headers=admin)
    assert bad.status_code == 400
    bad_perm = client.patch(f"/agents/{agent_id}", json={"permissions": ["nope.nope"]}, headers=admin)
    assert bad_perm.status_code == 400

    updated = client.patch(
        f"/agents/{agent_id}",
        json={"owner": "Treasury", "risk_level": "high", "description": "Updated"},
        headers=admin,
    )
    assert updated.status_code == 200
    body = updated.json()
    assert body["owner"] == "Treasury"
    assert body["risk_level"] == "HIGH"
    assert body["description"] == "Updated"

    events = client.get("/audit-events?event_type=agent_updated", headers=auditor).json()
    assert events["total"] == 1
    assert "Treasury" in events["items"][0]["message"] or "risk_level" in events["items"][0]["message"]
    assert client.patch("/agents/agent_missing", json={"owner": "x"}, headers=admin).status_code == 404
    assert client.get("/agents/agent_missing", headers=admin).status_code == 404
