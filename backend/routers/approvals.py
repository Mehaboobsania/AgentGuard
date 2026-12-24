"""Human-in-the-loop approval queue: list, inspect, approve, deny."""
from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

import auth
import gateway
from database import get_db
from models import ActionRequest, ApprovalRequest, User
from schemas import ApprovalDecision

router = APIRouter(prefix="/approvals", tags=["approvals"])


def _approval_public(appr: ApprovalRequest, action: Optional[ActionRequest] = None) -> dict:
    return {
        "id": appr.id,
        "action_request_id": appr.action_request_id,
        "request_id": action.request_id if action else "",
        "requested_by_agent": appr.requested_by_agent,
        "requested_by_user": appr.requested_by_user or "",
        "action": appr.action,
        "tool": appr.action,
        "arguments": appr.arguments(),
        "reason": appr.reason or "",
        "risk_score": appr.risk_score,
        "risk_level": appr.risk_level,
        "status": appr.status,
        "requested_at": appr.requested_at,
        "expires_at": appr.expires_at,
        "approved_by": appr.approved_by,
        "approved_at": appr.approved_at,
        "consumed_at": appr.consumed_at,
        "rejection_reason": appr.rejection_reason,
        "decision_note": appr.decision_note,
        "source": action.source if action else "",
        "threat_level": action.threat_level if action else "",
        "threat_score": action.threat_score if action else 0,
    }


def _decision_error(exc: Exception) -> HTTPException:
    if isinstance(exc, gateway.ApprovalError):
        return HTTPException(status_code=exc.status_code, detail=exc.message)
    return HTTPException(status_code=400, detail=str(exc))


@router.get("")
def list_approvals(status: Optional[str] = None, limit: int = 200,
                   user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    # Lazily expire anything past its TTL so the queue never shows stale items.
    gateway.expire_stale_approvals(db)
    query = db.query(ApprovalRequest)
    if status:
        query = query.filter(ApprovalRequest.status == status.upper())
    rows = query.order_by(ApprovalRequest.requested_at.desc()).limit(max(1, min(limit, 500))).all()
    action_ids = [r.action_request_id for r in rows]
    actions = {
        a.id: a for a in db.query(ActionRequest).filter(ActionRequest.id.in_(action_ids)).all()
    } if action_ids else {}
    return [_approval_public(r, actions.get(r.action_request_id)) for r in rows]


@router.get("/{approval_id}")
def get_approval(approval_id: str, user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    gateway.expire_stale_approvals(db)
    appr = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
    if not appr:
        raise HTTPException(status_code=404, detail="Approval request not found")
    action = db.query(ActionRequest).filter(ActionRequest.id == appr.action_request_id).first()
    data = _approval_public(appr, action)
    if action:
        data["explainability"] = action.explainability()
    return data


@router.post("/{approval_id}/approve")
def approve(approval_id: str, body: ApprovalDecision,
            user: User = Depends(auth.require_approver), db: Session = Depends(get_db)):
    """Approve a pending action. The approver identity comes from the authenticated session."""
    note = (body.note or body.reason or "").strip()
    try:
        return gateway.approve_action(db, approval_id, user.name, note=note, approver_id=user.id)
    except gateway.ApprovalError as exc:
        raise _decision_error(exc)


@router.post("/{approval_id}/deny")
def deny(approval_id: str, body: ApprovalDecision,
         user: User = Depends(auth.require_approver), db: Session = Depends(get_db)):
    """Deny a pending action. The action is never executed."""
    reason = (body.reason or body.note or "").strip()
    try:
        return gateway.deny_action(db, approval_id, reason, user.name, denier_id=user.id)
    except gateway.ApprovalError as exc:
        raise _decision_error(exc)
