"""Policy management, what-if simulation, and the optional LLM policy assistant."""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

import audit
import auth
import gateway
import llm_providers
import policy_engine
import risk_engine
import threat_detection
import tool_registry
from database import get_db
from models import Agent, Policy, User, now
from schemas import PolicyAssistRequest, PolicyCreate, PolicySimulateRequest, PolicyUpdate
from ws_manager import manager

router = APIRouter(prefix="/policies", tags=["policies"])

_CONDITION_FIELD_RE = re.compile(r"^[a-z_][a-z0-9_]{0,39}$")
_TEXT_OPERATORS = {"in", "not_in", "contains"}


def _policy_public(policy: Policy, agent_name: Optional[str] = None) -> dict:
    return {
        "id": policy.id, "name": policy.name, "description": policy.description or "",
        "enabled": bool(policy.enabled), "priority": policy.priority,
        "agent_id": policy.agent_id,
        "agent_name": agent_name if agent_name is not None else ("Global" if not policy.agent_id else ""),
        "scope": "agent" if policy.agent_id else "global",
        "tool": policy.tool, "effect": policy.effect,
        "condition_field": policy.condition_field, "condition_operator": policy.condition_operator,
        "condition_value": policy.condition_value, "condition_value_text": policy.condition_value_text,
        "condition": policy_engine.describe_condition(policy),
        "created_by": policy.created_by or "", "created_at": policy.created_at, "updated_at": policy.updated_at,
    }


def _agent_names(db: Session) -> dict[str, str]:
    return {agent.id: agent.name for agent in db.query(Agent).all()}


def _resolve_agent_id(db: Session, agent_id: Optional[str]) -> Optional[str]:
    if agent_id in (None, "", "global"):
        return None
    agent = db.query(Agent).filter((Agent.id == agent_id) | (Agent.name == agent_id)).first()
    if not agent:
        raise HTTPException(status_code=400, detail=f"Unknown agent '{agent_id}'")
    return agent.id


def _normalize_policy(db: Session, data: dict) -> dict:
    """Validate a complete policy definition and return normalized fields."""
    tool = (data.get("tool") or "").strip()
    spec = tool_registry.get_spec(tool)
    if spec is None:
        raise HTTPException(status_code=400, detail=f"Unknown tool '{tool}'. Use GET /tools for the registry.")

    effect = (data.get("effect") or "").strip().upper()
    if effect not in policy_engine.VALID_EFFECTS:
        raise HTTPException(status_code=400, detail="effect must be ALLOW, DENY, or REQUIRE_APPROVAL")

    agent_id = _resolve_agent_id(db, data.get("agent_id"))

    operator = (data.get("condition_operator") or "always").strip().lower()
    if operator not in policy_engine.VALID_OPERATORS:
        raise HTTPException(status_code=400, detail=f"condition_operator must be one of: {', '.join(policy_engine.VALID_OPERATORS)}")

    field = (data.get("condition_field") or "always").strip().lower()
    value = data.get("condition_value")
    value_text = data.get("condition_value_text")

    if operator == "always":
        field, value, value_text = "always", None, None
    else:
        if field == "always" or not _CONDITION_FIELD_RE.match(field):
            raise HTTPException(status_code=400, detail="condition_field must name a tool argument when a condition operator is used")
        if field not in spec.args:
            raise HTTPException(
                status_code=400,
                detail=f"Tool '{tool}' has no argument '{field}'. Valid arguments: {', '.join(spec.args) or '(none)'}",
            )
        if operator in policy_engine.NUMERIC_OPERATORS:
            if value is None or not isinstance(value, (int, float)) or isinstance(value, bool):
                raise HTTPException(status_code=400, detail=f"condition_value must be a number for operator '{operator}'")
            try:
                numeric = float(value)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="condition_value must be numeric")
            if numeric != numeric or numeric in (float("inf"), float("-inf")):
                raise HTTPException(status_code=400, detail="condition_value must be finite")
            value, value_text = numeric, None
        elif operator in _TEXT_OPERATORS:
            if not value_text or not str(value_text).strip():
                raise HTTPException(status_code=400, detail=f"condition_value_text is required for operator '{operator}'")
            value, value_text = None, str(value_text).strip()
        else:  # eq / neq
            if value is None and (value_text is None or not str(value_text).strip()):
                raise HTTPException(status_code=400, detail="eq/neq requires condition_value or condition_value_text")
            if value is not None:
                try:
                    value = float(value)
                except (TypeError, ValueError):
                    value = None
                    value_text = str(data.get("condition_value_text") or "").strip() or None
            value_text = str(value_text).strip() if value_text else None

    return {
        "agent_id": agent_id, "tool": tool, "effect": effect,
        "condition_field": field, "condition_operator": operator,
        "condition_value": value, "condition_value_text": value_text,
    }


@router.get("")
def list_policies(agent_id: Optional[str] = None, tool: Optional[str] = None, enabled: Optional[bool] = None,
                  user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    query = db.query(Policy)
    if agent_id:
        resolved = _resolve_agent_id(db, agent_id)
        query = query.filter((Policy.agent_id == resolved) | (Policy.agent_id.is_(None)))
    if tool:
        query = query.filter(Policy.tool == tool)
    if enabled is not None:
        query = query.filter(Policy.enabled == enabled)
    rows = query.order_by(Policy.priority.asc(), Policy.created_at.asc()).all()
    names = _agent_names(db)
    return [_policy_public(p, names.get(p.agent_id, "")) for p in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_policy(body: PolicyCreate, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    data = body.model_dump()
    normalized = _normalize_policy(db, data)
    policy = Policy(
        name=body.name.strip(), description=body.description, enabled=body.enabled,
        priority=body.priority, created_by=user.name, created_at=now(), updated_at=now(), **normalized,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    names = _agent_names(db)
    agent_label = names.get(policy.agent_id, "Global") if policy.agent_id else "Global"
    audit.record_event(
        db, event_type="policy_created", user_id=user.id, tool=policy.tool, decision=policy.effect,
        message=f"Policy '{policy.name}' created by {user.name} ({policy.effect} on {policy.tool} for {agent_label})",
    )
    manager.broadcast_sync({
        "event_type": "policy_created", "policy_id": policy.id, "name": policy.name, "tool": policy.tool,
        "effect": policy.effect, "timestamp": now().isoformat() + "Z",
    })
    return _policy_public(policy, names.get(policy.agent_id, ""))


@router.patch("/{policy_id}")
def update_policy(policy_id: str, body: PolicyUpdate, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    updates = body.model_dump(exclude_unset=True)
    merged = {
        "tool": updates.get("tool", policy.tool),
        "effect": updates.get("effect", policy.effect),
        "agent_id": updates.get("agent_id", policy.agent_id),
        "condition_field": updates.get("condition_field", policy.condition_field),
        "condition_operator": updates.get("condition_operator", policy.condition_operator),
        "condition_value": updates.get("condition_value", policy.condition_value),
        "condition_value_text": updates.get("condition_value_text", policy.condition_value_text),
    }
    normalized = _normalize_policy(db, merged)
    for key, value in normalized.items():
        setattr(policy, key, value)
    for key in ("name", "description", "enabled", "priority"):
        if key in updates and updates[key] is not None:
            setattr(policy, key, updates[key].strip() if key == "name" else updates[key])
    policy.updated_at = now()
    db.commit()
    db.refresh(policy)
    names = _agent_names(db)
    audit.record_event(
        db, event_type="policy_updated", user_id=user.id, tool=policy.tool, decision=policy.effect,
        message=f"Policy '{policy.name}' updated by {user.name} (enabled={policy.enabled}, effect={policy.effect})",
    )
    manager.broadcast_sync({
        "event_type": "policy_updated", "policy_id": policy.id, "name": policy.name,
        "enabled": bool(policy.enabled), "effect": policy.effect, "timestamp": now().isoformat() + "Z",
    })
    return _policy_public(policy, names.get(policy.agent_id, ""))


@router.delete("/{policy_id}")
def delete_policy(policy_id: str, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    name, tool = policy.name, policy.tool
    db.delete(policy)
    db.commit()
    audit.record_event(
        db, event_type="policy_deleted", user_id=user.id, tool=tool,
        message=f"Policy '{name}' deleted by {user.name}",
    )
    manager.broadcast_sync({
        "event_type": "policy_deleted", "policy_id": policy_id, "name": name, "timestamp": now().isoformat() + "Z",
    })
    return {"deleted": True, "id": policy_id, "name": name}


@router.post("/simulate")
def simulate_policy(body: PolicySimulateRequest, user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    """Evaluate a hypothetical action WITHOUT executing the tool or writing records."""
    agent = db.query(Agent).filter((Agent.id == body.agent_id) | (Agent.name == body.agent_id)).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    spec = tool_registry.get_spec(body.tool)
    validation_errors: list[str] = []
    cleaned: dict = {}
    if spec is None:
        validation_errors = [f"Unknown tool '{body.tool[:60]}'"]
        effective_args = body.arguments or {}
    else:
        cleaned, validation_errors = tool_registry.validate_arguments(spec, body.arguments or {})
        effective_args = cleaned if not validation_errors else (body.arguments or {})

    kswitch = gateway.kill_switch_active(db)
    decision = policy_engine.evaluate(db, agent, body.tool, effective_args, kswitch)
    threat = threat_detection.analyze(body.tool, body.arguments or {})
    risk = risk_engine.assess_risk(body.tool, effective_args, agent=agent, threat_report=threat)
    threshold = gateway.risk_escalation_threshold(db)

    final_decision = decision.decision
    final_reason = decision.reason
    overlays: list[dict] = []
    if validation_errors:
        final_decision = "DENY"
        final_reason = "Invalid tool call would be blocked before execution: " + "; ".join(validation_errors[:5])
        overlays.append({"type": "validation_block", "detail": final_reason})
    elif threat.hard_block:
        top = sorted(threat.findings, key=lambda f: -f.score)[0]
        final_decision = "DENY"
        final_reason = f"Deterministic threat detection would block this action ({', '.join(sorted(threat.codes))}): {top.message}"
        overlays.append({"type": "threat_block", "detail": final_reason, "codes": sorted(threat.codes)})
    elif final_decision == "ALLOW" and threat.level in ("HIGH", "CRITICAL") and spec and spec.mutating:
        final_decision = "REQUIRE_APPROVAL"
        final_reason = f"Elevated threat score {threat.score}/100 ({threat.level}) on a mutating action would require human approval."
        overlays.append({"type": "threat_escalation", "detail": final_reason})
    elif final_decision == "ALLOW" and spec and spec.mutating and risk.score >= threshold:
        final_decision = "REQUIRE_APPROVAL"
        final_reason = f"Risk score {risk.score}/100 meets the escalation threshold ({threshold}); human approval would be required."
        overlays.append({"type": "risk_escalation", "detail": final_reason, "threshold": threshold})

    return {
        "agent": agent.name, "tool": body.tool, "arguments": body.arguments,
        "permission_check": {"permission": decision.permission, "granted": decision.permission_granted},
        "policy_evaluations": decision.evaluations,
        "policy_decision": decision.decision,
        "decision": final_decision, "reason": final_reason,
        "validation": {"passed": not validation_errors, "errors": validation_errors, "arguments": cleaned},
        "threat": threat.to_dict(),
        "risk": risk.to_dict(),
        "overlays": overlays,
        "note": "Simulation only -- no tool was executed and no ActionRequest or audit event was recorded.",
    }


# ---------------------------------------------------------------------------
# Optional LLM policy assistant (proposals only; never activates anything)
# ---------------------------------------------------------------------------
def _deterministic_policy_proposal(instruction: str, agent_name: Optional[str]) -> dict:
    text = (instruction or "").lower()
    amount_match = re.search(r"(?:rs\.?|inr|usd|eur|₹|\$|€)?\s?([\d][\d,]*(?:\.\d+)?)", text)
    amount = float(amount_match.group(1).replace(",", "")) if amount_match else 5000.0

    if "refund" in text:
        tool = "refund_customer"
    elif "deploy" in text:
        tool = "deploy_production"
    elif "payment" in text or "pay " in text:
        tool = "create_payment"
    elif "export" in text:
        tool = "export_customers"
    elif "delete" in text:
        tool = "delete_customer"
    else:
        tool = "create_payment"

    spec = tool_registry.get_spec(tool)
    negative = any(word in text for word in ("never", "deny", "block", "prohibit", "forbid"))
    proposals: list[dict] = []
    if spec and "amount" in spec.args:
        if negative:
            proposals.append({
                "name": f"{tool}: deny all", "tool": tool, "effect": "DENY",
                "condition_field": "always", "condition_operator": "always", "condition_value": None,
            })
        else:
            proposals.append({
                "name": f"{tool}: allow up to {amount:g}", "tool": tool, "effect": "ALLOW",
                "condition_field": "amount", "condition_operator": "lte", "condition_value": amount,
            })
            proposals.append({
                "name": f"{tool}: approval above {amount:g}", "tool": tool, "effect": "REQUIRE_APPROVAL",
                "condition_field": "amount", "condition_operator": "gt", "condition_value": amount,
            })
    else:
        proposals.append({
            "name": f"{tool}: {'deny all' if negative else 'require approval'}",
            "tool": tool, "effect": "DENY" if negative else "REQUIRE_APPROVAL",
            "condition_field": "always", "condition_operator": "always", "condition_value": None,
        })

    return {
        "proposed_policies": proposals,
        "agent_name": agent_name,
        "generated_by": "deterministic",
        "model": "offline-rule-engine",
        "note": "This is only a proposal. Nothing has been saved. Review and POST to /policies to activate.",
    }


def _sanitize_proposal(raw: Any) -> Optional[dict]:
    if not isinstance(raw, dict):
        return None
    tool = raw.get("tool")
    spec = tool_registry.get_spec(tool) if isinstance(tool, str) else None
    if spec is None:
        return None
    effect = str(raw.get("effect") or "").upper()
    if effect not in policy_engine.VALID_EFFECTS:
        return None
    operator = str(raw.get("condition_operator") or "always").lower()
    if operator not in policy_engine.VALID_OPERATORS:
        return None
    field = str(raw.get("condition_field") or "always").lower()
    value = raw.get("condition_value")
    if operator == "always":
        field, value = "always", None
    else:
        if field not in spec.args:
            return None
        if operator in policy_engine.NUMERIC_OPERATORS:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                try:
                    value = float(value)
                except (TypeError, ValueError):
                    return None
        else:
            return None
    name = str(raw.get("name") or f"{tool}: {effect.lower()}")[:120]
    return {
        "name": name, "tool": tool, "effect": effect, "condition_field": field,
        "condition_operator": operator, "condition_value": value, "condition_value_text": None,
    }


def _llm_policy_proposal(instruction: str, agent_name: Optional[str], model: Optional[str] = None) -> dict:
    tools = ", ".join(sorted(tool_registry.TOOL_SPECS))
    prompt = (
        "You turn a plain-English access-control instruction into a JSON policy proposal for AgentGuard, "
        "an AI-agent permission gateway.\n"
        "Respond with ONLY a JSON object: {\"proposed_policies\": [{\"name\": \"<short name>\", \"tool\": \"<tool>\", "
        "\"effect\": \"ALLOW|DENY|REQUIRE_APPROVAL\", \"condition_field\": \"amount|always|<arg>\", "
        "\"condition_operator\": \"lte|lt|gte|gt|eq|neq|always\", \"condition_value\": <number or null>}]}\n"
        f"Valid tool names: {tools}.\n"
        "Conditions on numeric arguments use lte/lt/gte/gt with a numeric condition_value; unconditional rules use "
        "condition_field 'always' and condition_operator 'always'.\n"
        f"Instruction: {instruction}"
    )
    parsed: Optional[dict] = None
    used: Optional[str] = None
    if llm_providers.get_llm_provider() != "off":
        if llm_providers.featherless_available():
            try:
                parsed = llm_providers.featherless_json_completion(prompt, model=model)
                used = "featherless"
            except Exception:
                parsed = None
        if parsed is None and llm_providers.anthropic_available():
            try:
                parsed = llm_providers.anthropic_json_completion(prompt, model=model)
                used = "anthropic"
            except Exception:
                parsed = None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("proposed_policies"), list):
        raise RuntimeError("no usable LLM policy proposal")

    cleaned = [item for item in (_sanitize_proposal(p) for p in parsed["proposed_policies"][:6]) if item]
    if not cleaned:
        raise RuntimeError("LLM proposal contained no valid policies")
    return {
        "proposed_policies": cleaned,
        "agent_name": agent_name,
        "generated_by": used,
        "model": model or (llm_providers.get_featherless_model() if used == "featherless" else "claude"),
        "note": "LLM-assisted proposal only. Nothing has been saved. Review and POST to /policies to activate.",
    }


@router.post("/assist")
def policy_assist(body: PolicyAssistRequest, user: User = Depends(auth.require_admin)):
    """Convert plain English into a structured policy *proposal*. Never activates it."""
    try:
        return _llm_policy_proposal(body.instruction, body.agent_name, model=body.model)
    except Exception:
        return _deterministic_policy_proposal(body.instruction, body.agent_name)
