"""Security alert feed: list and acknowledge alerts raised by the gateway."""
from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

import audit
import auth
from database import get_db
from models import SecurityAlert, User, now
from ws_manager import manager

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _alert_public(alert: SecurityAlert) -> dict:
    try:
        meta = json.loads(alert.metadata_json or "{}")
    except (TypeError, ValueError):
        meta = {}
    return {
        "id": alert.id, "alert_type": alert.alert_type, "severity": alert.severity,
        "title": alert.title, "description": alert.description or "",
        "agent_id": alert.agent_id, "agent_name": alert.agent_name,
        "request_id": alert.request_id, "tool": alert.tool, "status": alert.status,
        "metadata": meta if isinstance(meta, dict) else {},
        "created_at": alert.created_at, "acknowledged_by": alert.acknowledged_by,
        "acknowledged_at": alert.acknowledged_at,
    }


@router.get("")
def list_alerts(
    status: Optional[str] = None, severity: Optional[str] = None, alert_type: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    user: User = Depends(auth.require_reader), db: Session = Depends(get_db),
):
    query = db.query(SecurityAlert)
    if status:
        query = query.filter(SecurityAlert.status == status.upper())
    if severity:
        query = query.filter(SecurityAlert.severity == severity.upper())
    if alert_type:
        query = query.filter(SecurityAlert.alert_type == alert_type)
    total = query.count()
    rows = query.order_by(SecurityAlert.created_at.desc()).limit(limit).all()
    open_count = db.query(SecurityAlert).filter(SecurityAlert.status == "OPEN").count()
    return {"items": [_alert_public(a) for a in rows], "total": total, "open": open_count}


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: str, user: User = Depends(auth.require_approver), db: Session = Depends(get_db)):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if alert.status == "ACKNOWLEDGED":
        raise HTTPException(status_code=409, detail="Alert has already been acknowledged")
    alert.status = "ACKNOWLEDGED"
    alert.acknowledged_by = user.name
    alert.acknowledged_at = now()
    db.commit()
    db.refresh(alert)
    audit.record_event(
        db, event_type="alert_acknowledged", request_id=alert.request_id or "", agent_id=alert.agent_id or "",
        agent_name=alert.agent_name or "", user_id=user.id, tool=alert.tool or "", decision="ACKNOWLEDGED",
        message=f"Alert {alert.id} ('{alert.title}') acknowledged by {user.name}"[:1000],
    )
    manager.broadcast_sync({
        "event_type": "alert_acknowledged", "alert_id": alert.id, "acknowledged_by": user.name,
        "timestamp": now().isoformat() + "Z",
    })
    return _alert_public(alert)
