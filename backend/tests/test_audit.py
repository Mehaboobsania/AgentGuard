"""Tamper-evident audit chain: verification, tamper detection, filters, and export."""
from __future__ import annotations

import json

from sqlalchemy import text


def _allow(client, cs_headers, customer_id="cust-4821"):
    resp = client.post(
        "/gateway/action",
        json={"tool": "get_customer", "arguments": {"customer_id": customer_id}},
        headers=cs_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["decision"] == "ALLOW"
    return resp.json()


def _deny(client, cs_headers):
    resp = client.post(
        "/gateway/action",
        json={"tool": "export_customers", "arguments": {"limit": 100}},
        headers=cs_headers,
    )
    assert resp.json()["decision"] == "DENY"
    return resp.json()


def test_audit_chain_links_events_and_verifies(client, cs_headers, auditor, keys):
    # An operator login is audited too.
    assert client.post("/auth/login", json={"api_key": keys["operators"]["admin"]}).status_code == 200
    _allow(client, cs_headers)
    _deny(client, cs_headers)
    _allow(client, cs_headers, "cust-1001")

    verify = client.get("/audit-events/verify", headers=auditor)
    assert verify.status_code == 200
    status = verify.json()
    assert status["verified"] is True
    assert status["events_checked"] == status["total_events"] == 4
    assert status["broken_at"] is None and status["broken_seq"] is None
    assert len(status["head_hash"]) == 64
    assert "chain intact" in status["message"].lower()

    exported = client.get("/audit-events/export?format=json", headers=auditor)
    assert exported.status_code == 200
    events = exported.json()["events"]
    assert [e["event_type"] for e in events] == [
        "operator_login", "action_executed", "action_blocked", "action_executed",
    ]
    assert events[0]["previous_event_hash"] == "GENESIS"
    for previous, current in zip(events, events[1:]):
        assert current["previous_event_hash"] == previous["current_event_hash"]
        assert len(current["current_event_hash"]) == 64
    assert status["head_hash"] == events[-1]["current_event_hash"]

    system = client.get("/system/status", headers=auditor).json()
    assert system["audit_chain_verified"] is True
    assert system["audit_chain"]["head_hash"] == status["head_hash"]

    listed = client.get("/audit-events", headers=auditor).json()
    assert listed["total"] == 4
    assert listed["head_hash"] == status["head_hash"]
    assert [e["seq"] for e in listed["items"]] == sorted((e["seq"] for e in listed["items"]), reverse=True)


def test_tampering_with_event_content_is_detected(client, cs_headers, auditor, db):
    _allow(client, cs_headers)
    _deny(client, cs_headers)
    assert client.get("/audit-events/verify", headers=auditor).json()["verified"] is True

    # Directly edit a stored event behind the application's back.
    db.execute(text("UPDATE audit_events SET message = 'tampered with' WHERE seq = (SELECT MIN(seq) FROM audit_events)"))
    db.commit()

    verify = client.get("/audit-events/verify", headers=auditor).json()
    assert verify["verified"] is False
    assert "content hash mismatch" in verify["message"].lower()
    assert verify["broken_seq"] == 1
    assert verify["broken_at"]
    assert verify["events_checked"] == 0

    status = client.get("/system/status", headers=auditor).json()
    assert status["audit_chain_verified"] is False
    assert "broken" in status["audit_chain_message"].lower()


def test_deleting_a_middle_event_breaks_the_chain(client, cs_headers, auditor, db):
    _allow(client, cs_headers, "cust-4821")
    _allow(client, cs_headers, "cust-1001")
    _allow(client, cs_headers, "cust-1002")
    assert client.get("/audit-events/verify", headers=auditor).json()["verified"] is True

    db.execute(text("DELETE FROM audit_events WHERE seq = 2"))
    db.commit()

    verify = client.get("/audit-events/verify", headers=auditor).json()
    assert verify["verified"] is False
    assert "previous_event_hash mismatch" in verify["message"].lower()
    assert verify["broken_seq"] == 3
    assert verify["events_checked"] == 1
    assert verify["total_events"] == 2


def test_reordered_or_forged_hash_is_detected(client, cs_headers, auditor, db):
    _allow(client, cs_headers)
    _deny(client, cs_headers)

    db.execute(text("UPDATE audit_events SET current_event_hash = 'deadbeef' WHERE seq = 2"))
    db.commit()
    verify = client.get("/audit-events/verify", headers=auditor).json()
    assert verify["verified"] is False
    assert verify["broken_seq"] == 2
    assert "mismatch" in verify["message"].lower()


def test_new_events_after_tamper_do_not_heal_the_chain(client, cs_headers, auditor, db):
    _allow(client, cs_headers)
    db.execute(text("UPDATE audit_events SET decision = 'DENY' WHERE seq = 1"))
    db.commit()
    _allow(client, cs_headers)

    verify = client.get("/audit-events/verify", headers=auditor).json()
    assert verify["verified"] is False
    assert verify["broken_seq"] == 1
    assert verify["total_events"] == 2


def test_audit_filters_pagination_and_search(client, cs_headers, auditor):
    _allow(client, cs_headers)
    _deny(client, cs_headers)
    _allow(client, cs_headers, "cust-1001")

    blocked = client.get("/audit-events?event_type=action_blocked&decision=DENY", headers=auditor).json()
    assert blocked["total"] == 1
    item = blocked["items"][0]
    assert item["event_type"] == "action_blocked"
    assert item["decision"] == "DENY"
    assert item["agent_name"] == "CustomerSupportAgent"
    assert item["execution_status"] == "NOT_EXECUTED"
    assert item["tool"] == "export_customers"
    assert item["arguments"] == {"limit": 100}
    assert item["previous_event_hash"] and item["current_event_hash"]

    by_tool = client.get("/audit-events?tool=get_customer", headers=auditor).json()
    assert by_tool["total"] == 2
    by_agent = client.get("/audit-events?agent=CustomerSupportAgent&decision=allow", headers=auditor).json()
    assert by_agent["total"] == 2
    by_request = client.get(f"/audit-events?request_id={item['request_id']}", headers=auditor).json()
    assert by_request["total"] == 1
    searched = client.get("/audit-events?q=export_customers", headers=auditor).json()
    assert searched["total"] == 1
    nothing = client.get("/audit-events?agent=NoSuchAgent", headers=auditor).json()
    assert nothing["total"] == 0 and nothing["items"] == []

    page1 = client.get("/audit-events?limit=2&offset=0", headers=auditor).json()
    page2 = client.get("/audit-events?limit=2&offset=2", headers=auditor).json()
    assert page1["total"] == page2["total"] == 3
    assert len(page1["items"]) == 2 and len(page2["items"]) == 1
    assert {e["seq"] for e in page1["items"]}.isdisjoint({e["seq"] for e in page2["items"]})


def test_audit_export_json_csv_and_validation(client, cs_headers, auditor):
    _allow(client, cs_headers)
    _deny(client, cs_headers)

    exported_json = client.get("/audit-events/export?format=json&decision=ALLOW", headers=auditor)
    assert exported_json.status_code == 200
    assert exported_json.headers["content-type"].startswith("application/json")
    assert "attachment" in exported_json.headers["content-disposition"]
    payload = exported_json.json()
    assert "exported_at" in payload
    assert len(payload["events"]) == 1
    assert payload["events"][0]["decision"] == "ALLOW"
    assert payload["events"][0]["event_type"] == "action_executed"

    exported_csv = client.get("/audit-events/export?format=csv", headers=auditor)
    assert exported_csv.status_code == 200
    assert exported_csv.headers["content-type"].startswith("text/csv")
    assert "attachment" in exported_csv.headers["content-disposition"]
    lines = exported_csv.text.strip().splitlines()
    assert lines[0].startswith("seq,id,created_at,event_type,request_id")
    assert "current_event_hash" in lines[0]
    assert len(lines) == 3  # header + 2 events
    assert "action_executed" in exported_csv.text and "action_blocked" in exported_csv.text

    bad = client.get("/audit-events/export?format=xml", headers=auditor)
    assert bad.status_code == 400
    assert client.get("/audit-events/export").status_code == 401


def test_audit_events_record_operator_mutations(client, admin, auditor):
    created = client.post(
        "/policies",
        json={"name": "Audited policy", "tool": "get_customer", "effect": "ALLOW", "priority": 42},
        headers=admin,
    )
    policy_id = created.json()["id"]
    client.patch(f"/policies/{policy_id}", json={"enabled": False}, headers=admin)
    client.delete(f"/policies/{policy_id}", headers=admin)
    client.post("/system/kill-switch", json={"enabled": True}, headers=admin)
    client.post("/system/kill-switch", json={"enabled": False}, headers=admin)

    events = client.get("/audit-events?limit=50", headers=auditor).json()["items"]
    types = [e["event_type"] for e in events]
    for expected in ("policy_created", "policy_updated", "policy_deleted", "kill_switch_changed"):
        assert expected in types, expected
    created_event = next(e for e in events if e["event_type"] == "policy_created")
    assert "Audited policy" in created_event["message"]
    assert created_event["user_id"]

    verify = client.get("/audit-events/verify", headers=auditor).json()
    assert verify["verified"] is True
    assert verify["total_events"] == len(events)
    # Export is deterministic JSON with RFC3339-ish exported_at
    raw = client.get("/audit-events/export?format=json&limit=10000", headers=auditor).text
    assert json.loads(raw)["events"][0]["event_type"] == "policy_created"
