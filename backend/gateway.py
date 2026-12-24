"""
The AgentGuard Gateway -- the single choke point every protected action must
pass through.

Pipeline:
  1. Authenticate agent            (auth.py, by caller)
  2. Create ActionRequest + validate tool name and arguments (tool_registry)
  3. Deterministic threat detection on instructions + arguments (threat_detection)
  4. Policy engine: kill switches, permissions, DENY / APPROVAL / ALLOW, default-deny
  5. Deterministic risk scoring (risk_engine)
  6. Overlay: hard threat blocks and risk-based escalation to human approval
  7. Persist explainability (policy evaluations, risk factors, threat report)
  8. Audit the decision (hash-chained) and alert on threats
  9. Execute ONLY if permitted (immediately or after an authenticated approval)

This module never calls an LLM to decide ALLOW/DENY/APPROVAL.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import time
import uuid
from typing import Any

from sqlalchemy.orm import Session

import alerts
import audit
import policy_engine
import risk_engine
import threat_detection
import tool_executor
import tool_registry
from config import settings
from models import (
    ActionRequest,
    Agent,
    ApprovalRequest,
    PolicyEvaluation,
    RiskAssessment,
    SystemSetting,
    now,
)
from ws_manager import manager

logger = logging.getLogger("agentguard.gateway")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class ApprovalError(Exception):
    status_code = 400

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class ApprovalNotFound(ApprovalError):
    status_code = 404


class ApprovalConflict(ApprovalError):
    status_code = 409


class ApprovalExpired(ApprovalError):
    status_code = 410


class ApprovalReauthorizationError(ApprovalError):
    status_code = 403


# ---------------------------------------------------------------------------
# Settings / helpers
# ---------------------------------------------------------------------------
def _setting_row(db: Session, key: str) -> SystemSetting | None:
    return db.query(SystemSetting).filter(SystemSetting.key == key).first()


def kill_switch_active(db: Session) -> bool:
    row = _setting_row(db, "kill_switch")
    return bool(row and row.value == "on")


def runtime_int_setting(db: Session, key: str, default: int) -> int:
    row = _setting_row(db, key)
    if row and row.value:
        try:
            return int(float(row.value))
        except (TypeError, ValueError):
            return default
    return default


def get_setting(db: Session, key: str, default: str = "") -> str:
    row = _setting_row(db, key)
    return row.value if row and row.value is not None else default


def set_setting(db: Session, key: str, value: str, encrypted: bool = False) -> None:
    row = _setting_row(db, key)
    if not row:
        row = SystemSetting(key=key, value=value, encrypted=encrypted)
        db.add(row)
    else:
        row.value = value
        row.encrypted = encrypted
        row.updated_at = now()
    db.commit()


def approval_ttl_hours(db: Session) -> int:
    return max(1, runtime_int_setting(db, "approval_ttl_hours", settings.approval_ttl_hours))


def risk_escalation_threshold(db: Session) -> int:
    return max(50, min(101, runtime_int_setting(db, "risk_escalation_threshold", settings.risk_escalation_threshold)))


def _canonical(arguments: Any) -> str:
    return json.dumps(arguments if isinstance(arguments, dict) else {}, sort_keys=True, default=str)


def _broadcast(event_type: str, **fields) -> None:
    manager.broadcast_sync({"event_type": event_type, "timestamp": now().isoformat() + "Z", **fields})


_CONTEXT_KEYS = (
    "reason", "instruction", "prompt", "query", "user_message", "untrusted_content", "source_text",
    "conversation_id", "customer_id", "model_used", "provider_used", "source", "subject",
)


def _sanitize_context(context: Any) -> dict:
    if not isinstance(context, dict):
        return {}
    clean: dict[str, Any] = {}
    for key in _CONTEXT_KEYS:
        if key in context and context[key] is not None:
            value = context[key]
            clean[key] = value[:4000] if isinstance(value, str) else (str(value)[:200] if isinstance(value, (int, float)) else "")
    return clean


def _instruction_texts(context: dict, arguments: Any) -> list[str]:
    texts: list[str] = []
    for key in ("reason", "instruction", "prompt", "query", "user_message", "untrusted_content", "source_text", "subject"):
        value = context.get(key)
        if isinstance(value, str) and value.strip() and value not in texts:
            texts.append(value)
    if isinstance(arguments, dict):
        reason = arguments.get("reason")
        if isinstance(reason, str) and reason.strip() and reason not in texts:
            texts.append(reason)
    return texts


def _behavior_stats(db: Session, agent_id: str) -> dict[str, int]:
    since_blocks = now() - dt.timedelta(minutes=15)
    since_recent = now() - dt.timedelta(minutes=1)
    try:
        recent_blocks = (
            db.query(ActionRequest)
            .filter(ActionRequest.agent_id == agent_id, ActionRequest.decision == "DENY",
                    ActionRequest.created_at >= since_blocks)
            .count()
        )
        recent_actions = (
            db.query(ActionRequest)
            .filter(ActionRequest.agent_id == agent_id, ActionRequest.created_at >= since_recent)
            .count()
        )
    except Exception:  # pragma: no cover - defensive
        return {"recent_blocks": 0, "recent_actions": 0}
    return {"recent_blocks": recent_blocks, "recent_actions": recent_actions}


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------
def process_action(
    db: Session,
    agent: Agent,
    tool: str,
    arguments: dict,
    context: dict | None = None,
    user_id: str = "",
    source: str = "gateway",
) -> dict:
    context = _sanitize_context(context or {})
    source = (source or context.get("source") or "gateway")[:40]
    arguments = arguments if isinstance(arguments, dict) else {}

    # Idempotent reuse of an already-pending approval for the exact same request.
    if isinstance(arguments, dict):
        pending_rows = (
            db.query(ActionRequest)
            .filter(ActionRequest.agent_id == agent.id, ActionRequest.tool == tool,
                    ActionRequest.status == "WAITING_APPROVAL")
            .order_by(ActionRequest.created_at.desc())
            .limit(50)
            .all()
        )
        for pending in pending_rows:
            if pending.arguments() != arguments:
                continue
            approval = (
                db.query(ApprovalRequest)
                .filter(ApprovalRequest.action_request_id == pending.id, ApprovalRequest.status == "PENDING")
                .first()
            )
            if approval:
                if approval.expires_at and approval.expires_at <= now():
                    _expire_approval(db, approval)
                    continue
                return {
                    "request_id": pending.request_id, "action_request_id": pending.id,
                    "decision": pending.decision, "status": "PENDING_APPROVAL", "duplicate": True,
                    "risk_score": approval.risk_score, "risk_level": approval.risk_level,
                    "threat_score": pending.threat_score, "threat_level": pending.threat_level,
                    "reason": approval.reason or pending.reason or "Awaiting human approval",
                    "approval_id": approval.id, "result": None,
                    "explainability": pending.explainability(),
                }

    request_id = f"req_{uuid.uuid4().hex[:10]}"
    action_req = ActionRequest(
        request_id=request_id, agent_id=agent.id, user_id=(user_id or "")[:80], tool=tool[:60],
        arguments_json=_canonical(arguments), context_json=json.dumps(context, default=str),
        reason=(context.get("reason") or context.get("instruction") or "")[:1000],
        decision="PENDING", status="RECEIVED", source=source,
    )
    db.add(action_req)
    db.commit()
    db.refresh(action_req)

    started = time.perf_counter()
    _broadcast("action_received", request_id=request_id, action_request_id=action_req.id,
               agent_id=agent.id, agent_name=agent.name, tool=tool)

    stages: list[dict] = []
    overlays: list[dict] = []

    # --- 1. Tool validation -------------------------------------------------
    spec = tool_registry.get_spec(tool)
    validation_errors: list[str] = []
    if spec is None:
        validation_errors = [f"Unknown tool '{str(tool)[:60]}'"]
        cleaned_args: dict = {}
    else:
        cleaned_args, validation_errors = tool_registry.validate_arguments(spec, arguments)
    validation_ok = not validation_errors
    stages.append({
        "stage": "validation",
        "outcome": "passed" if validation_ok else "rejected",
        "detail": "Tool and arguments passed schema validation" if validation_ok else "; ".join(validation_errors[:5]),
    })

    # --- 2. Deterministic threat detection ----------------------------------
    threat = threat_detection.analyze(
        tool, arguments, _instruction_texts(context, arguments),
        subject_customer_id=str(context.get("customer_id")) if context.get("customer_id") else None,
    )
    stages.append({
        "stage": "threat_detection",
        "outcome": threat.level,
        "score": threat.score,
        "detail": threat_detection.summarize(threat),
    })

    # Evaluate policies and risk on normalized arguments when validation passed,
    # so "amount": "6000" and "amount": 6000 are treated identically.
    effective_args = cleaned_args if validation_ok else arguments

    # --- 3. Policy evaluation ------------------------------------------------
    kswitch = kill_switch_active(db)
    decision = policy_engine.evaluate(db, agent, tool, effective_args, kswitch)
    stages.append({
        "stage": "policy",
        "outcome": decision.decision,
        "detail": decision.reason,
    })

    # --- 4. Risk assessment --------------------------------------------------
    behavior = _behavior_stats(db, agent.id)
    risk = risk_engine.assess_risk(tool, effective_args, agent=agent, threat_report=threat, behavior=behavior)
    stages.append({
        "stage": "risk",
        "outcome": risk.level,
        "score": risk.score,
        "detail": f"Risk score {risk.score}/100 ({risk.level}) from {len(risk.factors)} factor(s)",
    })

    # --- 5. Final decision with overlays ------------------------------------
    final_decision = decision.decision
    final_reason = decision.reason
    threshold = risk_escalation_threshold(db)

    if not validation_ok:
        final_decision = "DENY"
        final_reason = "Invalid tool call -- blocked before execution: " + "; ".join(validation_errors[:5])
        overlays.append({"type": "validation_block", "detail": final_reason})
    elif threat.hard_block:
        top = sorted(threat.findings, key=lambda f: -f.score)[0]
        codes = ", ".join(sorted(threat.codes))
        final_decision = "DENY"
        final_reason = (
            f"Blocked by deterministic threat detection ({codes}): {top.message}. "
            f"Policy stage was {decision.decision}."
        )
        overlays.append({"type": "threat_block", "detail": top.message, "codes": sorted(threat.codes)})
    elif final_decision == "ALLOW" and threat.level in ("HIGH", "CRITICAL") and spec and spec.mutating:
        final_decision = "REQUIRE_APPROVAL"
        final_reason = (
            f"Elevated threat score {threat.score}/100 ({threat.level}) on a mutating action requires "
            f"human approval. Policy stage: {decision.reason}"
        )
        overlays.append({"type": "threat_escalation", "detail": final_reason})
    elif final_decision == "ALLOW" and spec and spec.mutating and risk.score >= threshold:
        final_decision = "REQUIRE_APPROVAL"
        final_reason = (
            f"Risk score {risk.score}/100 ({risk.level}) meets the escalation threshold ({threshold}); "
            f"human approval required. Policy stage: {decision.reason}"
        )
        overlays.append({"type": "risk_escalation", "detail": final_reason, "threshold": threshold})

    stages.append({"stage": "final", "outcome": final_decision, "detail": final_reason})

    explainability = {
        "stages": stages,
        "validation": {"passed": validation_ok, "errors": validation_errors,
                       "arguments": cleaned_args if validation_ok else arguments},
        "threat": threat.to_dict(),
        "policy": {
            "decision": decision.decision, "reason": decision.reason,
            "permission": decision.permission, "permission_granted": decision.permission_granted,
            "denied_by": decision.denied_by,
            "matched_policy": decision.matched_policy.name if decision.matched_policy else None,
            "matched_policy_id": decision.matched_policy.id if decision.matched_policy else None,
            "evaluations": decision.evaluations,
        },
        "risk": risk.to_dict(),
        "overlays": overlays,
        "behavior": behavior,
    }

    policies_triggered = ",".join(
        ev["policy_name"] for ev in decision.evaluations if ev.get("stage") == "policy_match"
    )
    stored_args = cleaned_args if validation_ok else arguments

    # --- Persist evaluation artifacts --------------------------------------
    for ev in decision.evaluations:
        if ev.get("stage") == "policy_match":
            db.add(PolicyEvaluation(
                action_request_id=action_req.id, policy_id=ev["policy_id"], policy_name=ev["policy_name"],
                matched=True, effect=ev["effect"], explanation=f"{ev['scope']}: {ev['condition']}",
            ))
    db.add(RiskAssessment(
        action_request_id=action_req.id, score=risk.score, level=risk.level,
        threat_score=threat.score, threat_level=threat.level,
        factors_json=json.dumps([f.to_dict() for f in risk.factors]),
    ))
    action_req.tool = tool[:60]
    action_req.arguments_json = _canonical(stored_args)
    action_req.risk_score = risk.score
    action_req.risk_level = risk.level
    action_req.threat_score = threat.score
    action_req.threat_level = threat.level
    action_req.reason = final_reason[:1000]
    action_req.explainability_json = json.dumps(explainability, default=str)
    action_req.duration_ms = int((time.perf_counter() - started) * 1000)
    db.commit()

    base_result = {
        "request_id": request_id, "action_request_id": action_req.id,
        "decision": final_decision, "risk_score": risk.score, "risk_level": risk.level,
        "threat_score": threat.score, "threat_level": threat.level,
        "reason": final_reason, "approval_id": None, "result": None, "status": "",
        "duplicate": False, "explainability": explainability,
    }

    # --- 6a. DENY ------------------------------------------------------------
    if final_decision == "DENY":
        action_req.decision = "DENY"
        action_req.status = "BLOCKED"
        db.commit()
        explanation = final_reason
        audit.record_event(
            db, request_id=request_id, event_type="action_blocked", agent_id=agent.id, agent_name=agent.name,
            user_id=user_id or "", tool=tool[:60], resource=decision.permission or tool[:60],
            arguments_json=_canonical(stored_args), decision="DENY", risk_score=risk.score, risk_level=risk.level,
            threat_score=threat.score, policies_triggered=policies_triggered, execution_status="NOT_EXECUTED",
            message=explanation[:2000],
        )
        _broadcast("action_blocked", request_id=request_id, action_request_id=action_req.id,
                   agent_id=agent.id, agent_name=agent.name, tool=tool, risk_score=risk.score,
                   risk_level=risk.level, decision="DENY", reason=final_reason)
        _raise_alerts_for_block(db, agent, threat, request_id, tool)
        base_result.update(status="BLOCKED", reason=explanation)
        return base_result

    # --- 6b. REQUIRE_APPROVAL ------------------------------------------------
    if final_decision == "REQUIRE_APPROVAL":
        pending_count = (
            db.query(ApprovalRequest)
            .filter(ApprovalRequest.status == "PENDING", ApprovalRequest.requested_by_agent == agent.name)
            .count()
        )
        if pending_count >= max(1, runtime_int_setting(db, "max_pending_approvals_per_agent", settings.max_pending_approvals_per_agent)):
            action_req.decision = "DENY"
            action_req.status = "BLOCKED"
            action_req.reason = "Approval queue limit reached for this agent"
            db.commit()
            reason = "Approval queue limit reached for this agent -- resolve pending approvals first."
            audit.record_event(
                db, request_id=request_id, event_type="action_blocked", agent_id=agent.id, agent_name=agent.name,
                user_id=user_id or "", tool=tool[:60], resource=decision.permission or tool[:60],
                arguments_json=_canonical(stored_args), decision="DENY", risk_score=risk.score,
                risk_level=risk.level, threat_score=threat.score, policies_triggered=policies_triggered,
                execution_status="NOT_EXECUTED", message=reason,
            )
            base_result.update(decision="DENY", status="BLOCKED", reason=reason)
            return base_result

        action_req.decision = "REQUIRE_APPROVAL"
        action_req.status = "WAITING_APPROVAL"
        db.commit()
        appr = ApprovalRequest(
            action_request_id=action_req.id, requested_by_agent=agent.name, requested_by_user=(user_id or "")[:80],
            action=tool[:60], arguments_json=_canonical(stored_args),
            reason=(final_reason or "")[:1000], risk_score=risk.score, risk_level=risk.level,
            status="PENDING", expires_at=now() + dt.timedelta(hours=approval_ttl_hours(db)),
        )
        db.add(appr)
        db.commit()
        db.refresh(appr)

        audit.record_event(
            db, request_id=request_id, event_type="approval_requested", agent_id=agent.id, agent_name=agent.name,
            user_id=user_id or "", tool=tool[:60], resource=decision.permission or tool[:60],
            arguments_json=_canonical(stored_args), decision="REQUIRE_APPROVAL", risk_score=risk.score,
            risk_level=risk.level, threat_score=threat.score, policies_triggered=policies_triggered,
            execution_status="PENDING", message=final_reason[:2000],
        )
        _broadcast("approval_required", request_id=request_id, action_request_id=action_req.id,
                   approval_id=appr.id, agent_id=agent.id, agent_name=agent.name, tool=tool,
                   risk_score=risk.score, risk_level=risk.level, decision="REQUIRE_APPROVAL",
                   reason=final_reason)

        base_result.update(status="PENDING_APPROVAL", approval_id=appr.id)
        return base_result

    # --- 6c. ALLOW: execute the protected tool -------------------------------
    return _execute_and_finalize(
        db, action_req, agent, tool, stored_args, user_id, final_reason, risk.score, risk.level,
        policies_triggered, decision.permission, request_id, threat_score=threat.score,
    )


def _raise_alerts_for_block(db: Session, agent: Agent, threat, request_id: str, tool: str) -> None:
    try:
        if threat.findings and threat.level in ("HIGH", "CRITICAL"):
            severity = threat.level if threat.level in ("HIGH", "CRITICAL") else "HIGH"
            categories = ", ".join(threat.categories) or "SUSPICIOUS_ACTIVITY"
            alerts.create_alert(
                db, alert_type="threat_blocked", severity=severity,
                title=f"Blocked {categories.lower()} attempt from {agent.name}",
                description=threat_detection.summarize(threat),
                agent_id=agent.id, agent_name=agent.name, request_id=request_id, tool=tool,
                metadata={"codes": sorted(threat.codes), "categories": threat.categories},
            )
        alerts.check_blocked_burst(db, agent, settings.blocked_burst_threshold, settings.blocked_burst_window_minutes)
    except Exception:  # pragma: no cover - alerting must never break the gateway
        logger.exception("Alert evaluation failed")


def _execute_and_finalize(
    db: Session, action_req: ActionRequest, agent: Agent, tool: str, arguments: dict,
    user_id: str, reason: str, score: int, level: str, policies_triggered: str,
    permission: str, request_id: str, approver: str = "", threat_score: int = 0,
) -> dict:
    started = time.perf_counter()
    try:
        tool_result = tool_executor.execute_tool(tool, arguments)
    except tool_executor.ToolExecutionError as exc:
        safe_message = exc.safe_message
        action_req.decision = "DENY"
        action_req.status = "FAILED"
        action_req.error = safe_message
        action_req.executed_at = now()
        action_req.duration_ms = int((time.perf_counter() - started) * 1000)
        db.commit()
        audit.record_event(
            db, request_id=request_id, event_type="execution_error", agent_id=agent.id, agent_name=agent.name,
            user_id=user_id or "", tool=tool[:60], resource=permission or tool[:60],
            arguments_json=_canonical(arguments), decision="DENY", risk_score=score, risk_level=level,
            threat_score=threat_score, policies_triggered=policies_triggered, execution_status="FAILED",
            approver=approver, message=f"Execution failed, action not completed: {safe_message}"[:2000],
        )
        _broadcast("execution_error", request_id=request_id, action_request_id=action_req.id,
                   agent_id=agent.id, agent_name=agent.name, tool=tool, decision="DENY",
                   error=safe_message, risk_score=score, risk_level=level)
        return {
            "request_id": request_id, "action_request_id": action_req.id, "decision": "DENY",
            "risk_score": score, "risk_level": level, "threat_score": threat_score,
            "reason": f"Execution failed, action not completed: {safe_message}",
            "approval_id": None, "result": None, "status": "FAILED",
            "explainability": action_req.explainability(),
        }

    result_json = json.dumps(tool_result, default=str, sort_keys=True)
    action_req.decision = "ALLOW"
    action_req.status = "EXECUTED"
    action_req.result_json = result_json
    action_req.error = ""
    action_req.executed_at = now()
    action_req.duration_ms = int((time.perf_counter() - started) * 1000)
    db.commit()

    audit.record_event(
        db, request_id=request_id, event_type="action_executed", agent_id=agent.id, agent_name=agent.name,
        user_id=user_id or "", tool=tool[:60], resource=permission or tool[:60],
        arguments_json=_canonical(arguments), decision="ALLOW", risk_score=score, risk_level=level,
        threat_score=threat_score, policies_triggered=policies_triggered, execution_status="EXECUTED",
        approver=approver, result_json=result_json, message=reason[:2000],
    )
    _broadcast("action_executed", request_id=request_id, action_request_id=action_req.id,
               agent_id=agent.id, agent_name=agent.name, tool=tool, risk_score=score, risk_level=level,
               decision="ALLOW", approver=approver, user_id=user_id)

    return {
        "request_id": request_id, "action_request_id": action_req.id, "decision": "ALLOW",
        "risk_score": score, "risk_level": level, "threat_score": threat_score, "reason": reason,
        "approval_id": None, "result": tool_result, "status": "EXECUTED",
        "explainability": action_req.explainability(),
    }


# ---------------------------------------------------------------------------
# Human approval workflow
# ---------------------------------------------------------------------------
def _record_approval_audit(db: Session, action_req: ActionRequest, agent: Agent | None, appr: ApprovalRequest,
                           event_type: str, decision: str, approver: str, message: str,
                           execution_status: str = "", user_id: str = "") -> None:
    audit.record_event(
        db, request_id=action_req.request_id if action_req else "", event_type=event_type,
        agent_id=agent.id if agent else "", agent_name=agent.name if agent else appr.requested_by_agent,
        user_id=user_id or (action_req.user_id if action_req else ""), tool=appr.action, decision=decision,
        risk_score=appr.risk_score, risk_level=appr.risk_level, approver=approver,
        execution_status=execution_status, message=message[:2000],
    )


def _expire_approval(db: Session, appr: ApprovalRequest) -> bool:
    """Atomically expire a single pending approval. Returns True if this call expired it."""
    changed = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == appr.id, ApprovalRequest.status == "PENDING")
        .update({"status": "EXPIRED", "decision_note": "Expired before a decision was made"}, synchronize_session=False)
    )
    db.commit()
    if changed != 1:
        return False
    action_req = db.query(ActionRequest).filter(ActionRequest.id == appr.action_request_id).first()
    if action_req and action_req.status == "WAITING_APPROVAL":
        action_req.decision = "DENY"
        action_req.status = "EXPIRED"
        action_req.error = "Approval request expired before a decision was made"
        db.commit()
    _record_approval_audit(
        db, action_req, None, appr, "approval_expired", "DENY", "system",
        "Approval request expired without a human decision; the action was not executed.",
        execution_status="NOT_EXECUTED",
    )
    _broadcast("approval_expired", approval_id=appr.id, action_request_id=appr.action_request_id,
               tool=appr.action, agent_name=appr.requested_by_agent)
    return True


def expire_stale_approvals(db: Session) -> int:
    """Expire every pending approval whose TTL has elapsed. Safe to call often."""
    current = now()
    stale = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.status == "PENDING", ApprovalRequest.expires_at.isnot(None),
                ApprovalRequest.expires_at <= current)
        .all()
    )
    count = 0
    for appr in stale:
        if _expire_approval(db, appr):
            count += 1
    return count


def approve_action(db: Session, approval_id: str, approved_by: str, note: str = "",
                   approver_id: str = "") -> dict:
    appr = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
    if not appr:
        raise ApprovalNotFound("Approval request not found")
    if appr.status == "PENDING" and appr.expires_at and appr.expires_at <= now():
        _expire_approval(db, appr)
        raise ApprovalExpired("Approval request has expired and can no longer be approved")
    if appr.status != "PENDING":
        raise ApprovalConflict(f"Approval request is already {appr.status.lower()} and cannot be decided again")

    # Atomic claim: only one concurrent decision can move PENDING -> APPROVING.
    claimed = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == approval_id, ApprovalRequest.status == "PENDING")
        .update({"status": "APPROVING"}, synchronize_session=False)
    )
    db.commit()
    if claimed != 1:
        db.refresh(appr)
        if appr.status == "EXPIRED":
            raise ApprovalExpired("Approval request has expired and can no longer be approved")
        raise ApprovalConflict(f"Approval request is already {appr.status.lower()} and cannot be decided again")
    db.refresh(appr)

    action_req = db.query(ActionRequest).filter(ActionRequest.id == appr.action_request_id).first()
    agent = db.query(Agent).filter(Agent.id == action_req.agent_id).first() if action_req else None
    arguments = json.loads(appr.arguments_json or "{}")
    context = action_req.context() if action_req else {}

    def _abort_reauth(message: str) -> None:
        appr.status = "DENIED"
        appr.approved_by = "system:reauthorization"
        appr.approved_at = now()
        appr.consumed_at = now()
        appr.rejection_reason = message
        if action_req:
            action_req.decision = "DENY"
            action_req.status = "BLOCKED"
            action_req.error = message
        db.commit()
        _record_approval_audit(db, action_req, agent, appr, "approval_auto_denied", "DENY", "system",
                               f"Approval could not proceed: {message}", execution_status="NOT_EXECUTED")
        _broadcast("approval_denied", approval_id=approval_id, action_request_id=appr.action_request_id,
                   tool=appr.action, agent_name=appr.requested_by_agent, reason=message, auto=True)
        raise ApprovalReauthorizationError(message)

    if not action_req or not agent:
        _abort_reauth("Re-authorization failed: the originating request or agent no longer exists.")

    # Re-authorization at approval time: approval never bypasses the gateway.
    kswitch = kill_switch_active(db)
    policy = policy_engine.evaluate(db, agent, action_req.tool, arguments, kswitch)
    if policy.decision == "DENY":
        _abort_reauth(f"Re-authorization failed: {policy.reason}")

    threat = threat_detection.analyze(
        action_req.tool, arguments, _instruction_texts(context, arguments),
        subject_customer_id=str(context.get("customer_id")) if context.get("customer_id") else None,
    )
    if threat.hard_block:
        _abort_reauth("Re-authorization failed: deterministic threat detection blocked this action.")

    appr.status = "APPROVED"
    appr.approved_by = approved_by
    appr.approved_at = now()
    appr.consumed_at = now()
    appr.decision_note = (note or "")[:1000] or None
    db.commit()

    _record_approval_audit(
        db, action_req, agent, appr, "approval_granted", "REQUIRE_APPROVAL", approved_by,
        f"Approved by {approved_by}" + (f": {note}" if note else ""), user_id=approver_id,
    )
    _broadcast("approval_granted", approval_id=approval_id, action_request_id=appr.action_request_id,
               approver=approved_by, tool=appr.action, agent_name=agent.name)

    result = _execute_and_finalize(
        db, action_req, agent, action_req.tool, arguments, action_req.user_id,
        f"Approved by {approved_by}" + (f": {note}" if note else ""),
        appr.risk_score, appr.risk_level,
        policy.matched_policy.name if policy.matched_policy else "", policy.permission,
        action_req.request_id, approver=approved_by, threat_score=threat.score,
    )
    result["approval_id"] = approval_id
    return result


def deny_action(db: Session, approval_id: str, reason: str, denied_by: str, denier_id: str = "") -> dict:
    appr = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
    if not appr:
        raise ApprovalNotFound("Approval request not found")
    if appr.status == "PENDING" and appr.expires_at and appr.expires_at <= now():
        _expire_approval(db, appr)
        raise ApprovalExpired("Approval request has expired and can no longer be decided")
    if appr.status != "PENDING":
        raise ApprovalConflict(f"Approval request is already {appr.status.lower()} and cannot be decided again")

    rejection = (reason or "Denied by administrator")[:500]
    decided_at = now()
    claimed = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == approval_id, ApprovalRequest.status == "PENDING")
        .update({
            "status": "DENIED", "approved_by": denied_by, "approved_at": decided_at,
            "consumed_at": decided_at, "rejection_reason": rejection, "decision_note": rejection,
        }, synchronize_session=False)
    )
    db.commit()
    if claimed != 1:
        db.refresh(appr)
        if appr.status == "EXPIRED":
            raise ApprovalExpired("Approval request has expired and can no longer be decided")
        raise ApprovalConflict(f"Approval request is already {appr.status.lower()} and cannot be decided again")
    db.refresh(appr)

    action_req = db.query(ActionRequest).filter(ActionRequest.id == appr.action_request_id).first()
    agent = db.query(Agent).filter(Agent.id == action_req.agent_id).first() if action_req else None
    if action_req:
        action_req.decision = "DENY"
        action_req.status = "DENIED"
        action_req.error = rejection
        db.commit()

    _record_approval_audit(db, action_req, agent, appr, "approval_denied", "DENY", denied_by,
                           f"Denied by {denied_by}: {rejection}", execution_status="NOT_EXECUTED",
                           user_id=denier_id)
    _broadcast("approval_denied", approval_id=approval_id, action_request_id=appr.action_request_id,
               tool=appr.action, agent_name=appr.requested_by_agent, reason=rejection, approver=denied_by)

    return {
        "approval_id": approval_id, "action_request_id": appr.action_request_id, "decision": "DENY",
        "status": "DENIED_NOT_EXECUTED", "reason": rejection,
    }
