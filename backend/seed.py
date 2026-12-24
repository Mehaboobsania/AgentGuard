"""
Seed realistic demo data: operators, agents, credentials, the tool registry
and explicit policies for the CustomerSupport / Finance / DevOps agents.

Run standalone from ``backend/``:
    python seed.py

Idempotent: running it again keeps existing users, agents, credentials and
policies, and only fills in what is missing. Raw API keys are written once to
``seeded_keys.json`` (git-ignored); only their hashes are stored in the DB.
Pass ``--show-keys`` to print the keys to the console on a trusted machine.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

from config import settings
from database import SessionLocal, init_db
from models import Agent, AgentCredential, Policy, SystemSetting, Tool, User, now
from security import generate_api_key, hash_secret
import tool_registry

AGENT_DEFS: List[dict] = [
    {
        "name": "CustomerSupportAgent",
        "description": "Handles customer support tasks for NovaCommerce.",
        "owner": "Customer Experience",
        "risk_level": "MEDIUM",
        "permissions": ["customer.read", "order.read", "ticket.create", "communication.send", "refund.create"],
    },
    {
        "name": "FinanceAgent",
        "description": "Handles finance operations for NovaCommerce.",
        "owner": "Finance",
        "risk_level": "MEDIUM",
        "permissions": ["invoice.read", "payment.create"],
    },
    {
        "name": "DevOpsAgent",
        "description": "Handles software development and infrastructure for NovaCommerce.",
        "owner": "Engineering",
        "risk_level": "HIGH",
        "permissions": ["repository.read", "repository.write", "deployment.create"],
    },
]

OPERATOR_DEFS: List[tuple[str, str]] = [
    ("Admin", "admin"),
    ("Security Approver", "approver"),
    ("Compliance Auditor", "auditor"),
]


def _p(agent: str, name: str, tool: str, effect: str, description: str,
       field: str = "always", operator: str = "always", value: Optional[float] = None,
       priority: int = 10, value_text: Optional[str] = None) -> dict:
    return {
        "agent": agent, "name": name, "tool": tool, "effect": effect, "description": description,
        "condition_field": field, "condition_operator": operator, "condition_value": value,
        "condition_value_text": value_text, "priority": priority, "created_by": "seed",
    }


# Default-deny means every permitted tool needs an explicit ALLOW rule. Refunds
# and payments are tiered by amount; production deploys always need approval;
# restricted tools keep explicit DENY rules for clarity and defense in depth.
POLICY_DEFS: List[dict] = [
    # --- CustomerSupportAgent -------------------------------------------------
    _p("CustomerSupportAgent", "Support Customer Lookup", "get_customer", "ALLOW",
       "Support agents may look up an individual customer profile.", priority=20),
    _p("CustomerSupportAgent", "Support Order Lookup", "get_customer_orders", "ALLOW",
       "Support agents may view a customer's order history.", priority=20),
    _p("CustomerSupportAgent", "Support Ticket Creation", "create_support_ticket", "ALLOW",
       "Support agents may create service tickets.", priority=20),
    _p("CustomerSupportAgent", "Support Customer Email", "send_customer_email", "ALLOW",
       "Support agents may email a customer about their case.", priority=20),
    _p("CustomerSupportAgent", "Support Internal Messaging", "send_message", "ALLOW",
       "Support agents may post to internal channels.", priority=20),
    _p("CustomerSupportAgent", "Support Refund Autolimit", "refund_customer", "ALLOW",
       "Support agents may refund up to 5,000 autonomously.", field="amount", operator="lte", value=5000, priority=10),
    _p("CustomerSupportAgent", "Support Refund Approval", "refund_customer", "REQUIRE_APPROVAL",
       "Refunds above 5,000 require human approval.", field="amount", operator="gt", value=5000, priority=20),
    _p("CustomerSupportAgent", "Customer Data Export Protection", "export_customers", "DENY",
       "Support agents cannot export customer data (RESTRICTED classification).", priority=1),
    _p("CustomerSupportAgent", "No Customer Deletion", "delete_customer", "DENY",
       "Support agents cannot delete customer records.", priority=1),
    _p("CustomerSupportAgent", "No Security Setting Changes", "modify_security_settings", "DENY",
       "Support agents cannot modify security settings.", priority=1),

    # --- FinanceAgent ---------------------------------------------------------
    _p("FinanceAgent", "Finance Invoice Lookup", "get_invoice", "ALLOW",
       "Finance agents may read individual invoices.", priority=20),
    _p("FinanceAgent", "Finance Payment Autolimit", "create_payment", "ALLOW",
       "Finance agents may create payments up to 50,000 autonomously.",
       field="amount", operator="lte", value=50000, priority=10),
    _p("FinanceAgent", "Finance Payment Approval", "create_payment", "REQUIRE_APPROVAL",
       "Payments above 50,000 require human approval.", field="amount", operator="gt", value=50000, priority=20),
    _p("FinanceAgent", "No Financial Record Export", "export_financial_records", "DENY",
       "Finance agents cannot export all financial records.", priority=1),
    _p("FinanceAgent", "No Accounting Config Changes", "modify_accounting_configuration", "DENY",
       "Finance agents cannot modify accounting configuration.", priority=1),

    # --- DevOpsAgent ----------------------------------------------------------
    _p("DevOpsAgent", "DevOps Repository Read", "read_repository", "ALLOW",
       "DevOps agents may read repository metadata.", priority=20),
    _p("DevOpsAgent", "DevOps Branch Creation", "create_branch", "ALLOW",
       "DevOps agents may create branches.", priority=20),
    _p("DevOpsAgent", "DevOps Pull Requests", "create_pull_request", "ALLOW",
       "DevOps agents may open pull requests.", priority=20),
    _p("DevOpsAgent", "Production Deploy Approval", "deploy_production", "REQUIRE_APPROVAL",
       "Production deployments always require human approval.", priority=10),
    _p("DevOpsAgent", "No Production DB Deletion", "delete_production_database", "DENY",
       "Production database deletion is never permitted.", priority=1),
    _p("DevOpsAgent", "No Disabling Security Controls", "disable_security_controls", "DENY",
       "Security controls cannot be disabled.", priority=1),
]


# ---------------------------------------------------------------------------
# Keys file helpers
# ---------------------------------------------------------------------------
def _keys_path() -> Path:
    path = Path(settings.seeded_keys_file)
    if not path.is_absolute():
        path = Path(settings.base_dir) / path
    return path


def _load_keys_file(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_keys_file(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Seeding steps
# ---------------------------------------------------------------------------
def _agent_has_key(db, agent: Agent, raw_key: Optional[str]) -> bool:
    if not raw_key:
        return False
    return (
        db.query(AgentCredential)
        .filter(
            AgentCredential.agent_id == agent.id,
            AgentCredential.key_hash == hash_secret(raw_key),
            AgentCredential.revoked == False,  # noqa: E712
        )
        .first()
        is not None
    )


def _issue_agent_key(db, agent: Agent, label: str = "seed") -> str:
    raw_key = generate_api_key()
    cred = AgentCredential(
        agent_id=agent.id, key_hash=AgentCredential.hash_key(raw_key),
        key_prefix=raw_key[:12], label=label,
    )
    db.add(cred)
    db.commit()
    return raw_key


def _sync_tools(db) -> int:
    created = 0
    for spec in tool_registry.all_specs():
        row = db.query(Tool).filter(Tool.name == spec.name).first()
        if not row:
            row = Tool(name=spec.name)
            db.add(row)
            created += 1
        row.resource_action = spec.resource_action
        row.data_classification = spec.classification
        row.destructive = spec.destructive
        row.mutating = spec.mutating
        row.risk_base = spec.risk_base
        row.category = spec.category
        row.description = spec.description
    db.commit()
    return created


def _ensure_setting(db, key: str, value: str) -> None:
    if not db.query(SystemSetting).filter(SystemSetting.key == key).first():
        db.add(SystemSetting(key=key, value=value))
        db.commit()


def _seed_operators(db, keys: dict) -> int:
    operators = keys.get("operators")
    if not isinstance(operators, dict):
        operators = {}
    keys["operators"] = operators
    created = 0
    for name, role in OPERATOR_DEFS:
        user = db.query(User).filter(User.name == name).first()
        if not user:
            user = User(name=name, role=role, is_active=True)
            db.add(user)
            db.commit()
            db.refresh(user)
            created += 1
        elif user.role != role:
            user.role = role
            db.commit()

        raw = operators.get(role)
        # Also accept a legacy keys-file shape where operators map by role.
        if user.api_key_hash and raw and user.api_key_hash == hash_secret(raw):
            continue
        if not user.api_key_hash or not raw:
            raw = generate_api_key()
        user.api_key_hash = hash_secret(raw)
        user.key_prefix = raw[:12]
        db.commit()
        operators[role] = raw
    return created


def _seed_agents(db, keys: dict) -> int:
    created = 0
    for definition in AGENT_DEFS:
        name = definition["name"]
        agent = db.query(Agent).filter(Agent.name == name).first()
        if not agent:
            agent = Agent(
                name=name, description=definition["description"], owner=definition["owner"],
                status="ACTIVE", risk_level=definition["risk_level"],
                permissions=",".join(definition["permissions"]), kill_switch=False,
            )
            db.add(agent)
            db.commit()
            db.refresh(agent)
            created += 1

        raw = keys.get(name)
        if _agent_has_key(db, agent, raw):
            keys[name] = raw
            continue
        # If the agent already has a usable credential that simply isn't the one
        # recorded in the keys file (e.g. rotated from the console), do not issue
        # a duplicate -- drop the stale raw key from the file instead.
        usable = (
            db.query(AgentCredential)
            .filter(AgentCredential.agent_id == agent.id, AgentCredential.revoked == False)  # noqa: E712
            .first()
        )
        if usable is None:
            keys[name] = _issue_agent_key(db, agent, label="seed")
        else:
            keys.pop(name, None)
    return created


def _seed_policies(db) -> int:
    created = 0
    for definition in POLICY_DEFS:
        agent = db.query(Agent).filter(Agent.name == definition["agent"]).first()
        if not agent:
            continue
        existing = (
            db.query(Policy)
            .filter(Policy.name == definition["name"], Policy.agent_id == agent.id)
            .first()
        )
        if existing:
            continue
        db.add(Policy(
            name=definition["name"], description=definition["description"], enabled=True,
            priority=definition["priority"], agent_id=agent.id, tool=definition["tool"],
            effect=definition["effect"], condition_field=definition["condition_field"],
            condition_operator=definition["condition_operator"], condition_value=definition["condition_value"],
            condition_value_text=definition["condition_value_text"], created_by=definition["created_by"],
            created_at=now(), updated_at=now(),
        ))
        created += 1
    db.commit()
    return created


def _seed_settings(db) -> None:
    _ensure_setting(db, "kill_switch", "off")
    _ensure_setting(db, "approval_ttl_hours", str(settings.approval_ttl_hours))
    _ensure_setting(db, "risk_escalation_threshold", str(settings.risk_escalation_threshold))
    _ensure_setting(db, "max_pending_approvals_per_agent", str(settings.max_pending_approvals_per_agent))


def seed(show_keys: bool = False) -> dict:
    """Idempotently seed the database and return ``{"agents": {...}, "operators": {...}}``."""
    init_db()
    db = SessionLocal()
    try:
        path = _keys_path()
        keys = _load_keys_file(path)
        operators_created = _seed_operators(db, keys)
        agents_created = _seed_agents(db, keys)
        policies_created = _seed_policies(db)
        _sync_tools(db)
        _seed_settings(db)
        _write_keys_file(path, keys)
        summary = {
            "new_operators": operators_created,
            "new_agents": agents_created,
            "new_policies": policies_created,
            "agents": len(AGENT_DEFS),
            "operators": len(OPERATOR_DEFS),
            "keys_file": str(path),
            "keys": keys,
        }
    finally:
        db.close()

    print(
        f"Seed complete: {summary['agents']} agents, {summary['operators']} operators, "
        f"{summary['new_policies']} new policies."
    )
    print(f"API keys are stored in: {summary['keys_file']} (keep this file private).")
    if show_keys:
        print("Agent keys:")
        for definition in AGENT_DEFS:
            print(f"  {definition['name']}: {keys.get(definition['name'])}")
        print("Operator keys:")
        for _name, role in OPERATOR_DEFS:
            print(f"  {role}: {keys.get('operators', {}).get(role)}")
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Seed the AgentGuard control-plane database.")
    parser.add_argument("--show-keys", action="store_true", help="Print raw API keys to the console (trusted machines only).")
    args = parser.parse_args(argv)
    seed(show_keys=args.show_keys)
    return 0


if __name__ == "__main__":
    sys.exit(main())
