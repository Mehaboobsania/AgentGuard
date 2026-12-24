"""
Deterministic authorization policy engine.

Evaluation order:
  1. Global emergency kill switch
  2. Agent status (must be ACTIVE)
  3. Per-agent kill switch
  4. Tool registry check (unknown tools fail closed)
  5. Permission check (resource.action must be granted to the agent)
  6. Load enabled policies for this tool (agent-specific + global) and match conditions
  7. Any matching DENY policy  -> DENY
  8. Missing permission        -> DENY
  9. Any matching REQUIRE_APPROVAL policy -> REQUIRE_APPROVAL
 10. Any matching ALLOW policy  -> ALLOW
 11. Default                    -> DENY (fail closed; an explicit ALLOW is required)

A matching DENY always wins over ALLOW, regardless of priority ordering.
No LLM is involved anywhere in this module.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Optional

from sqlalchemy.orm import Session

import tool_registry
from models import Agent, Policy

TOOL_TO_PERMISSION = tool_registry.TOOL_TO_PERMISSION

VALID_EFFECTS = ("ALLOW", "DENY", "REQUIRE_APPROVAL")
VALID_OPERATORS = ("always", "gt", "gte", "lt", "lte", "eq", "neq", "in", "not_in", "contains")
NUMERIC_OPERATORS = ("gt", "gte", "lt", "lte")


@dataclass
class PolicyDecision:
    decision: str  # ALLOW / DENY / REQUIRE_APPROVAL
    reason: str
    matched_policy: Optional[Policy] = None
    permission: str = ""
    permission_granted: bool = False
    denied_by: str = ""  # kill_switch / agent_status / agent_kill_switch / policy / permission / default
    evaluations: list[dict[str, Any]] = field(default_factory=list)


def describe_condition(policy: Policy) -> str:
    if policy.condition_operator == "always" or policy.condition_field == "always":
        return "always"
    if policy.condition_operator in NUMERIC_OPERATORS or (
        policy.condition_operator in ("eq", "neq") and policy.condition_value is not None
    ):
        return f"{policy.condition_field} {policy.condition_operator} {policy.condition_value}"
    return f"{policy.condition_field} {policy.condition_operator} {policy.condition_value_text or ''}".strip()


def _to_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else None
    if isinstance(value, str):
        try:
            number = float(value.strip())
            return number if math.isfinite(number) else None
        except ValueError:
            return None
    return None


def condition_matches(policy: Policy, arguments: dict[str, Any]) -> bool:
    operator = (policy.condition_operator or "always").lower()
    field_name = policy.condition_field or "always"
    if operator == "always" or field_name == "always":
        return True
    if not isinstance(arguments, dict) or field_name not in arguments:
        return False
    value = arguments.get(field_name)
    if value is None:
        return False

    if operator in NUMERIC_OPERATORS:
        number = _to_number(value)
        if number is None or policy.condition_value is None:
            return False
        cv = policy.condition_value
        return {
            "gt": number > cv,
            "gte": number >= cv,
            "lt": number < cv,
            "lte": number <= cv,
        }[operator]

    # eq / neq: numeric when a numeric threshold is configured and the argument is numeric.
    if operator in ("eq", "neq"):
        number = _to_number(value)
        if policy.condition_value is not None and number is not None:
            equal = number == policy.condition_value
        else:
            text = policy.condition_value_text
            if text is None:
                text = "" if policy.condition_value is None else str(policy.condition_value)
            equal = str(value).strip() == str(text).strip()
        return equal if operator == "eq" else not equal

    if operator in ("in", "not_in"):
        raw = policy.condition_value_text or ""
        options = {item.strip() for item in raw.split(",") if item.strip()}
        present = str(value).strip() in options
        return present if operator == "in" else not present

    if operator == "contains":
        needle = (policy.condition_value_text or "").lower()
        return bool(needle) and needle in str(value).lower()

    return False


def _policy_snapshot(policy: Policy) -> dict:
    return {
        "stage": "policy_match",
        "policy_id": policy.id,
        "policy_name": policy.name,
        "effect": policy.effect,
        "scope": "agent" if policy.agent_id else "global",
        "condition": describe_condition(policy),
        "description": policy.description or "",
    }


def evaluate(db: Session, agent: Agent, tool: str, arguments: dict[str, Any], kill_switch_on: bool) -> PolicyDecision:
    evaluations: list[dict[str, Any]] = []

    if kill_switch_on:
        evaluations.append({"stage": "kill_switch", "active": True})
        return PolicyDecision(
            decision="DENY",
            reason="Global emergency kill switch is ACTIVE -- all autonomous agent actions are blocked.",
            denied_by="kill_switch", evaluations=evaluations,
        )

    if agent.status != "ACTIVE":
        evaluations.append({"stage": "agent_status", "status": agent.status})
        return PolicyDecision(
            decision="DENY",
            reason=f"Agent '{agent.name}' is {agent.status}, so its requests are rejected.",
            denied_by="agent_status", evaluations=evaluations,
        )

    if bool(getattr(agent, "kill_switch", False)):
        evaluations.append({"stage": "agent_kill_switch", "active": True})
        return PolicyDecision(
            decision="DENY",
            reason=f"Per-agent kill switch is ACTIVE for '{agent.name}' -- its actions are blocked.",
            denied_by="agent_kill_switch", evaluations=evaluations,
        )

    if tool not in TOOL_TO_PERMISSION:
        evaluations.append({"stage": "tool_registry", "known": False})
        return PolicyDecision(
            decision="DENY",
            reason=f"Unknown tool '{tool[:60]}' is not registered with AgentGuard. Failing closed.",
            permission=tool[:60], permission_granted=False, denied_by="tool_registry", evaluations=evaluations,
        )

    permission = TOOL_TO_PERMISSION[tool]
    permission_granted = agent.has_permission(permission)
    evaluations.append({
        "stage": "permission_check", "permission": permission, "granted": permission_granted,
    })

    policies = (
        db.query(Policy)
        .filter(Policy.tool == tool, Policy.enabled == True)  # noqa: E712
        .filter((Policy.agent_id == agent.id) | (Policy.agent_id.is_(None)))
        .order_by(Policy.priority.asc())
        .all()
    )

    matching = [p for p in policies if condition_matches(p, arguments)]
    for policy in matching:
        evaluations.append(_policy_snapshot(policy))

    deny_policy = next((p for p in matching if p.effect == "DENY"), None)
    if deny_policy:
        return PolicyDecision(
            decision="DENY",
            reason=f'BLOCKED by policy "{deny_policy.name}": {deny_policy.description}',
            matched_policy=deny_policy, permission=permission,
            permission_granted=permission_granted, denied_by="policy", evaluations=evaluations,
        )

    if not permission_granted:
        return PolicyDecision(
            decision="DENY",
            reason=(
                f"Agent '{agent.name}' does not have permission '{permission}'. "
                f"Requests fail closed when the required permission is missing."
            ),
            permission=permission, permission_granted=False, denied_by="permission", evaluations=evaluations,
        )

    approval_policy = next((p for p in matching if p.effect == "REQUIRE_APPROVAL"), None)
    if approval_policy:
        return PolicyDecision(
            decision="REQUIRE_APPROVAL",
            reason=f'Policy "{approval_policy.name}" requires human approval: {approval_policy.description}',
            matched_policy=approval_policy, permission=permission,
            permission_granted=True, evaluations=evaluations,
        )

    allow_policy = next((p for p in matching if p.effect == "ALLOW"), None)
    if allow_policy:
        return PolicyDecision(
            decision="ALLOW",
            reason=f'Allowed by policy "{allow_policy.name}".',
            matched_policy=allow_policy, permission=permission,
            permission_granted=True, evaluations=evaluations,
        )

    return PolicyDecision(
        decision="DENY",
        reason=(
            f"No enabled ALLOW policy matches '{tool}' for agent '{agent.name}' (default-deny). "
            f"An administrator must add an explicit allow rule."
        ),
        permission=permission, permission_granted=permission_granted,
        denied_by="default_deny", evaluations=evaluations,
    )
