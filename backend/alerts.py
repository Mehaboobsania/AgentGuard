"""Security alerting derived from real gateway, audit, and provider signals."""
from __future__ import annotations

import datetime as dt
import json
import logging

from sqlalchemy.orm import Session

import audit
from models import Agent, SecurityAlert, now

logger = logging.getLogger("agentguard.alerts")

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def create_alert(
    db: Session,
    *,
    alert_type: str,
    severity: str,
    title: str,
    description: str = "",
    agent_id: str = "",
    agent_name: str = "",
    request_id: str = "",
    tool: str = "",
    metadata: dict | None = None,
    dedupe_minutes: int = 0,
) -> SecurityAlert | None:
    """Create an alert. With dedupe_minutes, an existing OPEN alert of the same
    type for the same agent suppresses duplicates inside the window."""
    try:
        severity = severity if severity in SEVERITIES else "MEDIUM"
        if dedupe_minutes > 0:
            cutoff = now() - dt.timedelta(minutes=dedupe_minutes)
            existing = (
                db.query(SecurityAlert)
                .filter(
                    SecurityAlert.alert_type == alert_type,
                    SecurityAlert.agent_id == agent_id,
                    SecurityAlert.status == "OPEN",
                    SecurityAlert.created_at >= cutoff,
                )
                .first()
            )
            if existing:
                return existing

        alert = SecurityAlert(
            alert_type=alert_type, severity=severity, title=title, description=description,
            agent_id=agent_id or "", agent_name=agent_name or "", request_id=request_id or "",
            tool=tool or "", status="OPEN", metadata_json=json.dumps(metadata or {}, default=str),
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        try:
            from ws_manager import manager
            manager.broadcast_sync({
                "event_type": "alert_created", "alert_id": alert.id, "alert_type": alert_type,
                "severity": severity, "title": title, "agent_name": agent_name,
                "timestamp": now().isoformat(),
            })
        except Exception:  # pragma: no cover - broadcast must never break alerting
            pass
        try:
            audit.record_event(
                db, request_id=request_id or "", event_type="security_alert", agent_id=agent_id or "",
                agent_name=agent_name or "", tool=tool or "", decision="", risk_level=severity,
                message=f"[{severity}] {title}: {description}"[:1000],
            )
        except Exception:  # pragma: no cover
            logger.exception("Failed to audit security alert")
        return alert
    except Exception:  # pragma: no cover - alerting is best-effort and must not break the gateway
        logger.exception("Failed to create security alert")
        db.rollback()
        return None


def check_blocked_burst(db: Session, agent: Agent, threshold: int, window_minutes: int) -> SecurityAlert | None:
    """Raise an alert when an agent accumulates repeated blocked requests."""
    from models import ActionRequest

    cutoff = now() - dt.timedelta(minutes=window_minutes)
    try:
        count = (
            db.query(ActionRequest)
            .filter(
                ActionRequest.agent_id == agent.id,
                ActionRequest.decision == "DENY",
                ActionRequest.created_at >= cutoff,
            )
            .count()
        )
    except Exception:  # pragma: no cover
        return None
    if count < threshold:
        return None
    return create_alert(
        db,
        alert_type="repeated_blocks", severity="HIGH",
        title=f"Repeated blocked requests from {agent.name}",
        description=f"{count} requests from agent '{agent.name}' were blocked in the last {window_minutes} minutes.",
        agent_id=agent.id, agent_name=agent.name,
        metadata={"blocked_count": count, "window_minutes": window_minutes},
        dedupe_minutes=window_minutes,
    )
