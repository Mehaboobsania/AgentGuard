"""Human-in-the-loop approval workflow: anti-replay, expiry, re-authorization, queue limits."""
from __future__ import annotations

import datetime as dt
import threading

from database import SessionLocal
import company_database
import gateway
from models import ActionRequest, ApprovalRequest, now

WALLET_SEED = 15400.0


def wallet() -> float:
    return float(company_database.get_customer("cust-4821")["wallet_balance"])


def test_approval_queue_detail_and_role_access(client, pending_approval, approver, auditor, admin):
    created, detail = pending_approval(amount=6000)
    approval_id = created["approval_id"]

    assert detail["id"] == approval_id
    assert detail["status"] == "PENDING"
    assert detail["tool"] == "refund_customer"
    assert detail["action"] == "refund_customer"
    assert detail["arguments"]["amount"] == 6000.0
    assert detail["requested_by_agent"] == "CustomerSupportAgent"
    assert detail["risk_score"] == 60
    assert detail["risk_level"] == "HIGH"
    assert detail["explainability"]["policy"]["matched_policy"] == "Support Refund Approval"
    assert detail["expires_at"]

    for headers in (admin, approver, auditor):
        listed = client.get("/approvals", headers=headers)
        assert listed.status_code == 200
        assert len(listed.json()) == 1
        assert listed.json()[0]["id"] == approval_id
        assert client.get(f"/approvals/{approval_id}", headers=headers).status_code == 200

    assert client.get(f"/approvals/{approval_id}", headers=auditor).status_code == 200
    assert client.get("/approvals/appr_missing", headers=auditor).status_code == 404
    assert client.get("/approvals", headers=auditor).json()[0]["id"] == approval_id
    assert detail["explainability"]["stages"]


def test_approve_executes_exactly_once_and_replay_is_rejected(
    client, pending_approval, approver, auditor, cs_headers, gateway_call,
):
    created, _ = pending_approval(amount=6000)
    approval_id = created["approval_id"]
    before = wallet()
    assert before == WALLET_SEED, "pending request must not move money"

    approved = client.post(f"/approvals/{approval_id}/approve", json={"note": "Verified with customer"}, headers=approver)
    assert approved.status_code == 200, approved.text
    result = approved.json()
    assert result["decision"] == "ALLOW"
    assert result["status"] == "EXECUTED"
    assert result["approval_id"] == approval_id
    assert result["result"]["status"] == "refunded"
    assert result["result"]["amount"] == 6000.0
    assert result["result"]["updated_wallet_balance"] == before + 6000
    assert wallet() == before + 6000

    detail = client.get(f"/approvals/{approval_id}", headers=auditor).json()
    assert detail["status"] == "APPROVED"
    assert detail["approved_by"] == "Security Approver"
    assert detail["approved_at"] is not None
    assert detail["consumed_at"] is not None
    assert detail["decision_note"] == "Verified with customer"
    assert client.get(f"/actions/{created['action_request_id']}", headers=auditor).json()["status"] == "EXECUTED"

    # Anti-replay: a decided approval can never be approved, denied, or executed again.
    for path, body in (
        ("approve", {"note": "again"}),
        ("deny", {"reason": "changed my mind"}),
    ):
        replay = client.post(f"/approvals/{approval_id}/{path}", json=body, headers=approver)
        assert replay.status_code == 409, replay.text
        assert "already approved" in replay.json()["detail"].lower()
    assert wallet() == before + 6000

    # The queue no longer lists it as pending.
    assert client.get("/approvals?status=PENDING", headers=approver).json() == []
    history = client.get("/approvals?status=APPROVED", headers=auditor).json()
    assert [item["id"] for item in history] == [approval_id]

    # Audit trail: requested -> granted -> executed, all hash-chained.
    types = [e["event_type"] for e in client.get("/audit-events?limit=50", headers=auditor).json()["items"]]
    assert "approval_requested" in types
    assert "approval_granted" in types
    assert "action_executed" in types
    assert client.get("/audit-events/verify", headers=auditor).json()["verified"] is True


def test_approved_action_rechecks_policy_and_risk_explainability(client, pending_approval, approver):
    created, _ = pending_approval(amount=6000)
    approved = client.post(
        f"/approvals/{created['approval_id']}/approve", json={}, headers=approver,
    ).json()
    explain = approved["explainability"]
    assert explain["policy"]["decision"] == "REQUIRE_APPROVAL"
    assert explain["policy"]["matched_policy"] == "Support Refund Approval"
    assert explain["policy"]["permission_granted"] is True
    final_stage = explain["stages"][-1]
    assert final_stage["stage"] == "final"
    assert final_stage["outcome"] == "REQUIRE_APPROVAL"
    assert explain["risk"]["score"] == 60


def test_approver_identity_comes_from_session_not_request_body(client, pending_approval, approver, auditor):
    created, _ = pending_approval(amount=6200)
    resp = client.post(
        f"/approvals/{created['approval_id']}/approve",
        json={"approved_by": "Chief Executive Officer", "note": "ok"},
        headers=approver,
    )
    assert resp.status_code == 200
    detail = client.get(f"/approvals/{created['approval_id']}", headers=auditor).json()
    assert detail["approved_by"] == "Security Approver"
    events = client.get("/audit-events?event_type=approval_granted", headers=auditor).json()
    assert events["items"][0]["approver"] == "Security Approver"
    assert events["items"][0]["user_id"]


def test_deny_never_executes_and_cannot_be_overturned(client, pending_approval, approver, auditor):
    created, _ = pending_approval(amount=6000)
    approval_id = created["approval_id"]
    before = wallet()

    denied = client.post(
        f"/approvals/{approval_id}/deny", json={"reason": "Customer already refunded"}, headers=approver,
    )
    assert denied.status_code == 200, denied.text
    body = denied.json()
    assert body["decision"] == "DENY"
    assert body["status"] == "DENIED_NOT_EXECUTED"
    assert body["reason"] == "Customer already refunded"
    assert wallet() == before

    detail = client.get(f"/approvals/{approval_id}", headers=auditor).json()
    assert detail["status"] == "DENIED"
    assert detail["approved_by"] == "Security Approver"
    assert detail["rejection_reason"] == "Customer already refunded"
    assert client.get(f"/actions/{created['action_request_id']}", headers=auditor).json()["status"] == "DENIED"

    assert client.post(f"/approvals/{approval_id}/approve", json={}, headers=approver).status_code == 409
    assert client.post(f"/approvals/{approval_id}/deny", json={}, headers=approver).status_code == 409
    assert wallet() == before
    assert client.get("/audit-events/verify", headers=auditor).json()["verified"] is True


def test_deny_default_reason(client, pending_approval, approver, auditor):
    created, _ = pending_approval(amount=6100)
    resp = client.post(f"/approvals/{created['approval_id']}/deny", json={}, headers=approver)
    assert resp.status_code == 200
    assert resp.json()["reason"] == "Denied by administrator"


def test_expired_approval_returns_410_and_never_executes(client, pending_approval, approver, auditor, db):
    created, _ = pending_approval(amount=6000)
    approval_id = created["approval_id"]
    before = wallet()
    row = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
    row.expires_at = now() - dt.timedelta(seconds=30)
    db.commit()

    resp = client.post(f"/approvals/{approval_id}/approve", json={}, headers=approver)
    assert resp.status_code == 410
    assert "expired" in resp.json()["detail"].lower()
    assert wallet() == before

    db.expire_all()
    detail = client.get(f"/approvals/{approval_id}", headers=auditor).json()
    assert detail["status"] == "EXPIRED"
    action = client.get(f"/actions/{created['action_request_id']}", headers=auditor).json()
    assert action["status"] == "EXPIRED"
    assert action["decision"] == "DENY"

    # A second decision attempt is a conflict, not a second execution.
    again = client.post(f"/approvals/{approval_id}/approve", json={}, headers=approver)
    assert again.status_code == 409
    deny = client.post(f"/approvals/{approval_id}/deny", json={"reason": "late"}, headers=approver)
    assert deny.status_code == 409
    assert wallet() == before

    expired_events = client.get("/audit-events?event_type=approval_expired", headers=auditor).json()
    assert expired_events["total"] == 1
    assert expired_events["items"][0]["approver"] == "system"


def test_stale_approvals_are_lazily_expired_from_queue(client, pending_approval, approver, auditor, db):
    created, _ = pending_approval(amount=6000)
    approval_id = created["approval_id"]
    row = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
    row.expires_at = now() - dt.timedelta(seconds=5)
    db.commit()

    # Listing the queue expires stale items before answering.
    assert client.get("/approvals?status=PENDING", headers=approver).json() == []
    expired = client.get("/approvals?status=EXPIRED", headers=auditor).json()
    assert [item["id"] for item in expired] == [approval_id]
    # And a late deny is refused with 409 (already expired).
    late = client.post(f"/approvals/{approval_id}/deny", json={"reason": "too late"}, headers=approver)
    assert late.status_code == 409


def test_ttl_setting_controls_new_approval_expiry(client, pending_approval, admin, approver):
    patched = client.patch("/system/settings", json={"approval_ttl_hours": 2}, headers=admin)
    assert patched.status_code == 200
    created, detail = pending_approval(amount=6300)
    requested = dt.datetime.fromisoformat(detail["requested_at"])
    expires = dt.datetime.fromisoformat(detail["expires_at"])
    assert dt.timedelta(hours=1, minutes=55) <= (expires - requested) <= dt.timedelta(hours=2, minutes=5)


def test_concurrent_approval_only_one_decision_wins(client, pending_approval, approver, auditor):
    created, _ = pending_approval(amount=6000)
    approval_id = created["approval_id"]
    before = wallet()
    barrier = threading.Barrier(2)
    outcomes: list[tuple[str, object]] = []
    lock = threading.Lock()

    def worker(name: str):
        db = SessionLocal()
        try:
            barrier.wait(timeout=10)
            result = gateway.approve_action(db, approval_id, name, note="concurrent")
            with lock:
                outcomes.append(("ok", result))
        except gateway.ApprovalError as exc:
            with lock:
                outcomes.append(("conflict", exc))
        except Exception as exc:  # pragma: no cover - surfaced as a failure
            with lock:
                outcomes.append(("error", exc))
        finally:
            db.close()

    threads = [threading.Thread(target=worker, args=(f"Approver-{i}",)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert not any(thread.is_alive() for thread in threads), "approval decision deadlocked"
    kinds = sorted(kind for kind, _ in outcomes)
    assert kinds.count("ok") == 1, outcomes
    assert kinds.count("conflict") == 1, outcomes
    conflict = next(value for kind, value in outcomes if kind == "conflict")
    assert isinstance(conflict, gateway.ApprovalConflict)
    assert wallet() == before + 6000, "the tool must have executed exactly once"

    detail = client.get(f"/approvals/{approval_id}", headers=auditor).json()
    assert detail["status"] == "APPROVED"
    assert detail["approved_by"] in ("Approver-0", "Approver-1")


def test_reauthorization_fails_when_policy_changes_after_request(
    client, pending_approval, approver, auditor, admin, db,
):
    created, _ = pending_approval(amount=6000)
    approval_id = created["approval_id"]
    before = wallet()

    policies = client.get("/policies?tool=refund_customer", headers=admin).json()
    approval_policy = next(p for p in policies if p["effect"] == "REQUIRE_APPROVAL" and p["name"] == "Support Refund Approval")
    patched = client.patch(f"/policies/{approval_policy['id']}", json={"effect": "DENY"}, headers=admin)
    assert patched.status_code == 200
    assert patched.json()["effect"] == "DENY"

    resp = client.post(f"/approvals/{approval_id}/approve", json={"note": "looks fine"}, headers=approver)
    assert resp.status_code == 403
    assert "re-authorization failed" in resp.json()["detail"].lower()
    assert wallet() == before

    detail = client.get(f"/approvals/{approval_id}", headers=auditor).json()
    assert detail["status"] == "DENIED"
    assert detail["approved_by"] == "system:reauthorization"
    assert "re-authorization failed" in detail["rejection_reason"].lower()
    action = client.get(f"/actions/{created['action_request_id']}", headers=auditor).json()
    assert action["status"] == "BLOCKED"
    assert action["decision"] == "DENY"
    assert action["result"] is None

    events = client.get("/audit-events?event_type=approval_auto_denied", headers=auditor).json()
    assert events["total"] == 1
    assert client.get("/audit-events/verify", headers=auditor).json()["verified"] is True


def test_reauthorization_fails_when_kill_switch_enabled_after_request(
    client, pending_approval, approver, auditor, admin,
):
    created, _ = pending_approval(amount=6000)
    approval_id = created["approval_id"]
    before = wallet()
    client.post("/system/kill-switch", json={"enabled": True}, headers=admin)

    resp = client.post(f"/approvals/{approval_id}/approve", json={}, headers=approver)
    assert resp.status_code == 403
    assert "kill switch" in resp.json()["detail"].lower()
    assert wallet() == before
    detail = client.get(f"/approvals/{approval_id}", headers=auditor).json()
    assert detail["status"] == "DENIED"
    assert detail["approved_by"] == "system:reauthorization"


def test_reauthorization_fails_when_agent_is_disabled_after_request(
    client, pending_approval, approver, auditor, admin, agent_ids,
):
    created, _ = pending_approval(amount=6000)
    client.patch(f"/agents/{agent_ids['CustomerSupportAgent']}", json={"status": "DISABLED"}, headers=admin)
    resp = client.post(f"/approvals/{created['approval_id']}/approve", json={}, headers=approver)
    assert resp.status_code == 403
    assert "re-authorization failed" in resp.json()["detail"].lower()
    assert wallet() == WALLET_SEED


def test_pending_queue_limit_blocks_new_approval_requests(
    client, gateway_call, cs_headers, devops_headers, admin, approver, auditor,
):
    patched = client.patch("/system/settings", json={"max_pending_approvals_per_agent": 2}, headers=admin)
    assert patched.status_code == 200
    assert patched.json()["max_pending_approvals_per_agent"] == 2

    for amount in (6001, 6002):
        data = gateway_call(
            cs_headers, "refund_customer", {"customer_id": "cust-4821", "amount": amount, "currency": "INR"},
        ).json()
        assert data["decision"] == "REQUIRE_APPROVAL"

    third = gateway_call(
        cs_headers, "refund_customer", {"customer_id": "cust-4821", "amount": 6003, "currency": "INR"},
    ).json()
    assert third["decision"] == "DENY"
    assert third["status"] == "BLOCKED"
    assert "queue limit" in third["reason"].lower()
    assert third["approval_id"] is None
    assert len(client.get("/approvals?status=PENDING", headers=approver).json()) == 2
    blocked = client.get("/audit-events?event_type=action_blocked", headers=auditor).json()
    assert any("queue limit" in item["message"].lower() for item in blocked["items"])

    # Another agent has its own independent queue (DevOps deploy is already pending, no limit hit).
    devops = gateway_call(
        devops_headers, "deploy_production", {"version": "v2.0.0", "environment": "production"},
    ).json()
    assert devops["decision"] == "REQUIRE_APPROVAL"
    assert devops["approval_id"]


def test_deciding_unknown_approval_returns_404(client, approver):
    assert client.post("/approvals/appr_missing/approve", json={}, headers=approver).status_code == 404
    assert client.post("/approvals/appr_missing/deny", json={"reason": "x"}, headers=approver).status_code == 404
