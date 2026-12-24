"""Tamper-evident audit log: search, verification, and export."""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Query, Session

import audit
import auth
from database import get_db
from models import AuditEvent, User

router = APIRouter(prefix="/audit-events", tags=["audit"])


def _parse_json(raw: str) -> dict:
    try:
        value = json.loads(raw or "{}")
        return value if isinstance(value, dict) else {"value": value}
    except (TypeError, ValueError):
        return {}


def _event_public(event: AuditEvent) -> dict:
    return {
        "seq": event.seq, "id": event.id, "request_id": event.request_id, "event_type": event.event_type,
        "agent_id": event.agent_id, "agent_name": event.agent_name, "user_id": event.user_id,
        "tool": event.tool, "resource": event.resource, "arguments": _parse_json(event.arguments_json),
        "decision": event.decision, "risk_score": event.risk_score, "risk_level": event.risk_level,
        "threat_score": event.threat_score, "policies_triggered": event.policies_triggered,
        "execution_status": event.execution_status, "approver": event.approver,
        "message": event.message, "previous_event_hash": event.previous_event_hash,
        "current_event_hash": event.current_event_hash, "created_at": event.created_at,
    }


def _apply_filters(query: Query, event_type: Optional[str], agent: Optional[str], decision: Optional[str],
                   tool: Optional[str], request_id: Optional[str], q: Optional[str]) -> Query:
    if event_type:
        query = query.filter(AuditEvent.event_type == event_type)
    if agent:
        query = query.filter((AuditEvent.agent_name == agent) | (AuditEvent.agent_id == agent))
    if decision:
        query = query.filter(AuditEvent.decision == decision.upper())
    if tool:
        query = query.filter(AuditEvent.tool == tool)
    if request_id:
        query = query.filter(AuditEvent.request_id == request_id)
    if q:
        like = f"%{q[:100]}%"
        query = query.filter(
            AuditEvent.message.ilike(like) | AuditEvent.agent_name.ilike(like) | AuditEvent.tool.ilike(like)
        )
    return query


@router.get("")
def list_audit_events(
    limit: int = 100, offset: int = 0, event_type: Optional[str] = None, agent: Optional[str] = None,
    decision: Optional[str] = None, tool: Optional[str] = None, request_id: Optional[str] = None,
    q: Optional[str] = None, user: User = Depends(auth.require_reader), db: Session = Depends(get_db),
):
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    base = _apply_filters(db.query(AuditEvent), event_type, agent, decision, tool, request_id, q)
    total = base.count()
    rows = (
        _apply_filters(db.query(AuditEvent), event_type, agent, decision, tool, request_id, q)
        .order_by(AuditEvent.seq.desc()).offset(offset).limit(limit).all()
    )
    return {
        "items": [_event_public(e) for e in rows],
        "total": total, "limit": limit, "offset": offset,
        "head_hash": audit.head_hash(db),
    }


@router.get("/verify")
def verify_audit_chain(user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    return audit.verify_chain(db).to_dict()


@router.get("/export")
def export_audit_events(
    format: str = "json", event_type: Optional[str] = None, agent: Optional[str] = None,
    decision: Optional[str] = None, tool: Optional[str] = None, request_id: Optional[str] = None,
    q: Optional[str] = None, limit: int = 2000,
    user: User = Depends(auth.require_reader), db: Session = Depends(get_db),
):
    """Download filtered audit events as JSON or CSV (read-only; never alters the chain)."""
    fmt = (format or "json").lower()
    if fmt not in ("json", "csv"):
        raise HTTPException(status_code=400, detail="format must be 'json' or 'csv'")
    limit = max(1, min(limit, 10000))
    rows = (
        _apply_filters(db.query(AuditEvent), event_type, agent, decision, tool, request_id, q)
        .order_by(AuditEvent.seq.asc()).limit(limit).all()
    )
    events = [_event_public(e) for e in rows]

    if fmt == "csv":
        buffer = io.StringIO()
        fields = [
            "seq", "id", "created_at", "event_type", "request_id", "agent_name", "user_id", "tool",
            "decision", "risk_score", "risk_level", "threat_score", "execution_status", "approver",
            "policies_triggered", "message", "previous_event_hash", "current_event_hash",
        ]
        writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for event in events:
            row = dict(event)
            row["arguments"] = json.dumps(row.get("arguments", {}), default=str)
            writer.writerow(row)
        return Response(
            content=buffer.getvalue(), media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="agentguard-audit-events.csv"'},
        )

    payload = {"exported_at": dt.datetime.now(dt.timezone.utc).isoformat(), "events": events}
    return Response(
        content=json.dumps(payload, default=str, indent=2), media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="agentguard-audit-events.json"'},
    )
