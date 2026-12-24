"""The core enforcement endpoint plus action history / inspection."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

import auth
import gateway
import llm_providers
from database import get_db
from models import ActionRequest, Agent, AgentCredential, ApprovalRequest, User
from schemas import GatewayActionRequest
from security import hash_secret

router = APIRouter(tags=["gateway"])


@router.post("/gateway/action")
def gateway_action(
    req: GatewayActionRequest,
    agent: Agent = Depends(auth.authenticate_agent),
    db: Session = Depends(get_db),
):
    """Authenticated agents submit every protected action here. Nothing executes without passing this gate."""
    if req.agent_id and req.agent_id not in (agent.id, agent.name):
        raise HTTPException(status_code=403, detail="agent_id in body does not match the authenticated credential")
    return gateway.process_action(
        db, agent, req.tool, req.arguments, req.context, user_id=req.user_id, source="gateway",
    )


def _action_summary(action: ActionRequest, agent_name: str, approval: Optional[ApprovalRequest] = None) -> dict:
    return {
        "id": action.id, "request_id": action.request_id, "agent_id": action.agent_id,
        "agent_name": agent_name, "tool": action.tool, "arguments": action.arguments(),
        "decision": action.decision, "status": action.status,
        "risk_score": action.risk_score, "risk_level": action.risk_level,
        "threat_score": action.threat_score, "threat_level": action.threat_level,
        "reason": action.reason or "", "error": action.error or "", "source": action.source or "",
        "duration_ms": action.duration_ms or 0, "created_at": action.created_at,
        "executed_at": action.executed_at,
        "approval_id": approval.id if approval else None,
        "approval_status": approval.status if approval else None,
    }


@router.get("/actions")
def list_actions(
    limit: int = 50, offset: int = 0, status: Optional[str] = None, decision: Optional[str] = None,
    agent: Optional[str] = None, tool: Optional[str] = None, source: Optional[str] = None,
    user: User = Depends(auth.require_reader), db: Session = Depends(get_db),
):
    limit = max(1, min(limit, 200))
    offset = max(0, offset)
    query = db.query(ActionRequest)
    if status:
        query = query.filter(ActionRequest.status == status.upper())
    if decision:
        query = query.filter(ActionRequest.decision == decision.upper())
    if agent:
        found = db.query(Agent).filter((Agent.id == agent) | (Agent.name == agent)).first()
        query = query.filter(ActionRequest.agent_id == (found.id if found else "__none__"))
    if tool:
        query = query.filter(ActionRequest.tool == tool)
    if source:
        query = query.filter(ActionRequest.source == source)
    total = query.count()
    rows = query.order_by(ActionRequest.created_at.desc()).limit(limit).offset(offset).all()

    agent_ids = {row.agent_id for row in rows if row.agent_id}
    agents = {a.id: a.name for a in db.query(Agent).filter(Agent.id.in_(agent_ids)).all()} if agent_ids else {}
    action_ids = [row.id for row in rows]
    approvals = {}
    if action_ids:
        for approval in (
            db.query(ApprovalRequest).filter(ApprovalRequest.action_request_id.in_(action_ids))
            .order_by(ApprovalRequest.requested_at.desc()).all()
        ):
            approvals.setdefault(approval.action_request_id, approval)

    return {
        "items": [_action_summary(row, agents.get(row.agent_id, "Unknown agent"), approvals.get(row.id)) for row in rows],
        "total": total, "limit": limit, "offset": offset,
    }


@router.get("/actions/{action_request_id}")
def get_action(
    action_request_id: str,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    """Action detail. Readable by any authenticated operator or by the owning agent."""
    action = (
        db.query(ActionRequest)
        .filter((ActionRequest.id == action_request_id) | (ActionRequest.request_id == action_request_id))
        .first()
    )
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")

    user: Optional[User] = None
    raw_session = request.cookies.get(auth.SESSION_COOKIE)
    if raw_session:
        user = auth.user_from_session_token(db, raw_session)
    if not user:
        bearer = auth.extract_bearer(authorization)
        if not bearer:
            raise HTTPException(status_code=401, detail="Authentication required")
        user = auth.authenticate_operator_key(db, bearer)
        if not user:
            cred = (
                db.query(AgentCredential)
                .filter(AgentCredential.key_hash == hash_secret(bearer), AgentCredential.revoked == False)  # noqa: E712
                .first()
            )
            if not cred or not cred.is_usable():
                raise HTTPException(status_code=401, detail="Invalid or revoked credentials")
            if cred.agent_id != action.agent_id:
                raise HTTPException(status_code=403, detail="This API key cannot read another agent's action")
    agent = db.query(Agent).filter(Agent.id == action.agent_id).first()
    approval = (
        db.query(ApprovalRequest).filter(ApprovalRequest.action_request_id == action.id)
        .order_by(ApprovalRequest.requested_at.desc()).first()
    )
    return {
        "id": action.id, "request_id": action.request_id, "agent_id": action.agent_id,
        "agent_name": agent.name if agent else "Unknown agent",
        "user_id": action.user_id or "", "tool": action.tool, "arguments": action.arguments(),
        "context": action.context(), "reason": action.reason or "",
        "decision": action.decision, "status": action.status,
        "risk_score": action.risk_score, "risk_level": action.risk_level,
        "threat_score": action.threat_score, "threat_level": action.threat_level,
        "result": action.result() if action.status == "EXECUTED" else None, "error": action.error or "",
        "explainability": action.explainability(),
        "source": action.source or "", "duration_ms": action.duration_ms or 0,
        "created_at": action.created_at, "executed_at": action.executed_at,
        "approval": {
            "id": approval.id, "status": approval.status, "requested_at": approval.requested_at,
            "expires_at": approval.expires_at, "approved_by": approval.approved_by,
            "approved_at": approval.approved_at, "decision_note": approval.decision_note,
            "rejection_reason": approval.rejection_reason,
        } if approval else None,
    }


@router.post("/actions/{action_request_id}/analyze")
def analyze_action_threat(
    action_request_id: str, user: User = Depends(auth.require_approver), db: Session = Depends(get_db),
):
    """Deterministic threat analysis for an action, optionally enriched by an LLM narrative."""
    action = (
        db.query(ActionRequest)
        .filter((ActionRequest.id == action_request_id) | (ActionRequest.request_id == action_request_id))
        .first()
    )
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    agent = db.query(Agent).filter(Agent.id == action.agent_id).first()
    context = action.context()
    instruction = context.get("reason") or context.get("instruction") or context.get("prompt") or ""
    analysis = llm_providers.featherless_security_analysis(
        tool=action.tool, arguments=action.arguments(), instruction=instruction,
        agent_name=agent.name if agent else "UnknownAgent",
    )
    return {"action_id": action.id, "tool": action.tool, "decision": action.decision, "analysis": analysis}
