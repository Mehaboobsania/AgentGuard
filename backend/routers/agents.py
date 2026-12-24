"""Agent inventory, lifecycle, kill switch, and credential management."""
from __future__ import annotations

import datetime as dt
import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

import audit
import auth
import tool_registry
from database import get_db
from models import (
    ActionRequest, Agent, AgentCredential, ApprovalRequest, Policy, User, now,
)
from schemas import AgentCreate, AgentUpdate, CredentialCreateRequest
from security import generate_api_key, key_prefix
from ws_manager import manager

router = APIRouter(prefix="/agents", tags=["agents"])

VALID_STATUSES = ("ACTIVE", "DISABLED", "REVOKED")
VALID_RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")


def resolve_agent(db: Session, agent_id: str) -> Agent | None:
    return db.query(Agent).filter((Agent.id == agent_id) | (Agent.name == agent_id)).first()


def _credential_public(cred: AgentCredential) -> dict:
    return {
        "id": cred.id, "key_prefix": cred.key_prefix, "label": cred.label or "",
        "created_at": cred.created_at, "last_used_at": cred.last_used_at,
        "expires_at": cred.expires_at, "revoked": bool(cred.revoked), "revoked_at": cred.revoked_at,
    }


def _validate_permissions(permissions: list[str]) -> list[str]:
    cleaned = [p.strip() for p in permissions if p and p.strip()]
    unknown = sorted({p for p in cleaned if p not in tool_registry.KNOWN_PERMISSIONS})
    if unknown:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown permission(s): {', '.join(unknown)}. Valid permissions: {', '.join(tool_registry.KNOWN_PERMISSIONS)}",
        )
    return list(dict.fromkeys(cleaned))


def _agent_stats(db: Session, agent_id: str) -> dict:
    total = db.query(func.count(ActionRequest.id)).filter(ActionRequest.agent_id == agent_id).scalar() or 0
    allowed = (
        db.query(func.count(ActionRequest.id))
        .filter(ActionRequest.agent_id == agent_id, ActionRequest.decision == "ALLOW").scalar() or 0
    )
    blocked = (
        db.query(func.count(ActionRequest.id))
        .filter(ActionRequest.agent_id == agent_id, ActionRequest.decision == "DENY").scalar() or 0
    )
    pending = (
        db.query(func.count(ActionRequest.id))
        .filter(ActionRequest.agent_id == agent_id, ActionRequest.status == "WAITING_APPROVAL").scalar() or 0
    )
    executed = (
        db.query(func.count(ActionRequest.id))
        .filter(ActionRequest.agent_id == agent_id, ActionRequest.status == "EXECUTED").scalar() or 0
    )
    active_credentials = (
        db.query(func.count(AgentCredential.id))
        .filter(AgentCredential.agent_id == agent_id, AgentCredential.revoked == False).scalar() or 0  # noqa: E712
    )
    return {
        "requests": total, "allowed": allowed, "blocked": blocked,
        "approval_required": pending, "executed": executed,
        "active_credentials": active_credentials,
    }


def _agent_public(db: Session, agent: Agent) -> dict:
    return {
        "id": agent.id, "name": agent.name, "description": agent.description or "",
        "owner": agent.owner or "", "status": agent.status, "risk_level": agent.risk_level,
        "permissions": agent.permission_list(), "kill_switch": bool(agent.kill_switch),
        "created_at": agent.created_at, "updated_at": agent.updated_at,
        "last_seen_at": agent.last_seen_at, "stats": _agent_stats(db, agent.id),
    }


@router.get("")
def list_agents(user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    agents = db.query(Agent).order_by(Agent.created_at.asc()).all()
    return [_agent_public(db, agent) for agent in agents]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_agent(body: AgentCreate, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    if db.query(Agent).filter(Agent.name == body.name).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Agent name already exists")
    permissions = _validate_permissions(body.permissions)
    risk_level = (body.risk_level or "MEDIUM").upper()
    if risk_level not in VALID_RISK_LEVELS:
        raise HTTPException(status_code=400, detail="risk_level must be LOW, MEDIUM, or HIGH")

    agent = Agent(
        name=body.name, description=body.description, owner=body.owner, status="ACTIVE",
        risk_level=risk_level, permissions=",".join(permissions), kill_switch=False,
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)

    raw_key = generate_api_key()
    cred = AgentCredential(
        agent_id=agent.id, key_hash=AgentCredential.hash_key(raw_key),
        key_prefix=key_prefix(raw_key), label="initial",
    )
    db.add(cred)
    db.commit()
    db.refresh(cred)

    audit.record_event(
        db, event_type="agent_created", agent_id=agent.id, agent_name=agent.name,
        user_id=user.id, decision="ALLOW",
        message=f"Agent '{agent.name}' created by {user.name} with permissions: {', '.join(permissions) or '(none)'}",
    )
    manager.broadcast_sync({
        "event_type": "agent_created", "agent_id": agent.id, "agent_name": agent.name,
        "timestamp": now().isoformat() + "Z",
    })
    return {
        "id": agent.id, "name": agent.name, "api_key": raw_key, "credential_id": cred.id,
        "note": "Store this API key now -- it will not be shown again.",
    }


@router.get("/{agent_id}")
def get_agent(agent_id: str, user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    agent = resolve_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    result = _agent_public(db, agent)
    policies = (
        db.query(Policy)
        .filter((Policy.agent_id == agent.id) | (Policy.agent_id.is_(None)))
        .order_by(Policy.priority.asc()).all()
    )
    recent = (
        db.query(ActionRequest).filter(ActionRequest.agent_id == agent.id)
        .order_by(ActionRequest.created_at.desc()).limit(25).all()
    )
    approvals = (
        db.query(ApprovalRequest).filter(ApprovalRequest.requested_by_agent == agent.name)
        .order_by(ApprovalRequest.requested_at.desc()).limit(25).all()
    )
    credentials = (
        db.query(AgentCredential).filter(AgentCredential.agent_id == agent.id)
        .order_by(AgentCredential.created_at.desc()).all()
    )
    result.update({
        "policies": [
            {"id": p.id, "name": p.name, "tool": p.tool, "effect": p.effect, "enabled": bool(p.enabled),
             "scope": "agent" if p.agent_id else "global", "priority": p.priority}
            for p in policies
        ],
        "recent_actions": [
            {"id": r.id, "request_id": r.request_id, "tool": r.tool, "decision": r.decision,
             "status": r.status, "risk_score": r.risk_score, "risk_level": r.risk_level,
             "threat_level": r.threat_level, "created_at": r.created_at}
            for r in recent
        ],
        "approval_history": [
            {"id": ap.id, "action": ap.action, "status": ap.status, "risk_score": ap.risk_score,
             "risk_level": ap.risk_level, "requested_at": ap.requested_at, "approved_by": ap.approved_by}
            for ap in approvals
        ],
        "credentials": [_credential_public(c) for c in credentials],
    })
    return result


@router.patch("/{agent_id}")
def update_agent(agent_id: str, body: AgentUpdate, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    agent = resolve_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    changes: list[str] = []

    if body.status is not None:
        new_status = body.status.upper()
        if new_status not in VALID_STATUSES:
            raise HTTPException(status_code=400, detail="status must be ACTIVE, DISABLED, or REVOKED")
        if new_status != agent.status:
            agent.status = new_status
            changes.append(f"status -> {new_status}")

    if body.permissions is not None:
        permissions = _validate_permissions(body.permissions)
        agent.set_permissions(permissions)
        changes.append(f"permissions -> [{', '.join(permissions)}]")

    if body.description is not None:
        agent.description = body.description
        changes.append("description updated")

    if body.owner is not None:
        agent.owner = body.owner
        changes.append("owner updated")

    if body.risk_level is not None:
        risk_level = body.risk_level.upper()
        if risk_level not in VALID_RISK_LEVELS:
            raise HTTPException(status_code=400, detail="risk_level must be LOW, MEDIUM, or HIGH")
        agent.risk_level = risk_level
        changes.append(f"risk_level -> {risk_level}")

    if body.kill_switch is not None and bool(body.kill_switch) != bool(agent.kill_switch):
        agent.kill_switch = bool(body.kill_switch)
        changes.append(f"kill_switch -> {'ON' if agent.kill_switch else 'OFF'}")

    agent.updated_at = now()
    db.commit()
    db.refresh(agent)

    if changes:
        event_type = "agent_kill_switch_changed" if any(c.startswith("kill_switch") for c in changes) else "agent_updated"
        audit.record_event(
            db, event_type=event_type, agent_id=agent.id, agent_name=agent.name, user_id=user.id,
            decision="ALLOW", message=f"Agent '{agent.name}' updated by {user.name}: {'; '.join(changes)}",
        )
        manager.broadcast_sync({
            "event_type": event_type, "agent_id": agent.id, "agent_name": agent.name,
            "kill_switch": bool(agent.kill_switch), "status": agent.status,
            "timestamp": now().isoformat() + "Z",
        })
    return _agent_public(db, agent)


@router.post("/{agent_id}/credentials", status_code=status.HTTP_201_CREATED)
def create_credential(agent_id: str, body: CredentialCreateRequest,
                      user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    agent = resolve_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    active_count = (
        db.query(func.count(AgentCredential.id))
        .filter(AgentCredential.agent_id == agent.id, AgentCredential.revoked == False).scalar() or 0  # noqa: E712
    )
    if active_count >= 10:
        raise HTTPException(status_code=409, detail="Credential limit reached for this agent; revoke an old key first")

    raw_key = generate_api_key()
    expires_at = now() + dt.timedelta(days=body.expires_in_days) if body.expires_in_days else None
    cred = AgentCredential(
        agent_id=agent.id, key_hash=AgentCredential.hash_key(raw_key), key_prefix=key_prefix(raw_key),
        label=body.label or "", expires_at=expires_at,
    )
    db.add(cred)
    db.commit()
    db.refresh(cred)
    audit.record_event(
        db, event_type="agent_credential_issued", agent_id=agent.id, agent_name=agent.name,
        user_id=user.id, decision="ALLOW",
        message=f"New API key '{cred.key_prefix}…' issued for agent '{agent.name}' by {user.name}",
    )
    return {
        "id": cred.id, "api_key": raw_key, "key_prefix": cred.key_prefix, "label": cred.label or "",
        "expires_at": cred.expires_at, "note": "Store this API key now -- it will not be shown again.",
    }


@router.post("/{agent_id}/credentials/{credential_id}/revoke")
def revoke_credential(agent_id: str, credential_id: str,
                      user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    agent = resolve_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    cred = (
        db.query(AgentCredential)
        .filter(AgentCredential.id == credential_id, AgentCredential.agent_id == agent.id).first()
    )
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found for this agent")
    if not cred.revoked:
        cred.revoked = True
        cred.revoked_at = now()
        db.commit()
        audit.record_event(
            db, event_type="agent_credential_revoked", agent_id=agent.id, agent_name=agent.name,
            user_id=user.id, decision="ALLOW",
            message=f"API key '{cred.key_prefix}…' revoked for agent '{agent.name}' by {user.name}",
        )
    return {"id": cred.id, "revoked": True, "revoked_at": cred.revoked_at}
