"""Health probes, system status, dashboard metrics, kill switch, tools, and runtime settings."""
from __future__ import annotations

import datetime as dt
import json
import logging
import time
from collections import defaultdict
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, text
from sqlalchemy.orm import Session

import audit
import auth
import company_database
import gateway
import llm_providers
import tool_registry
from config import settings
from database import get_db
from models import (
    ActionRequest, Agent, ApprovalRequest, Policy, SecurityAlert, SystemSetting, User, now,
)
from schemas import KillSwitchRequest, SettingsUpdateRequest
from ws_manager import manager

logger = logging.getLogger("agentguard.system")
router = APIRouter(tags=["system"])

_STARTED_AT = time.monotonic()


# ---------------------------------------------------------------------------
# Health probes (unauthenticated, read-only, no internals leaked)
# ---------------------------------------------------------------------------
@router.get("/health/live")
def health_live():
    return {"status": "ok", "service": settings.app_name, "version": settings.app_version}


@router.get("/health/ready")
def health_ready(db: Session = Depends(get_db)):
    checks: dict[str, str] = {}
    ok = True
    try:
        db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "unavailable"
        ok = False
    try:
        overview = company_database.get_database_overview()
        checks["company_database"] = "ok" if overview.get("status") == "online" else "degraded"
        if overview.get("status") != "online":
            ok = False
    except Exception:
        checks["company_database"] = "unavailable"
        ok = False
    payload = {"status": "ready" if ok else "not_ready", "checks": checks}
    return JSONResponse(status_code=200 if ok else 503, content=payload)


# ---------------------------------------------------------------------------
# System status
# ---------------------------------------------------------------------------
@router.get("/system/status")
def system_status(user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    kswitch = gateway.kill_switch_active(db)
    chain = audit.verify_chain(db)
    total_allowed = db.query(func.count(ActionRequest.id)).filter(ActionRequest.decision == "ALLOW").scalar() or 0
    total_blocked = db.query(func.count(ActionRequest.id)).filter(ActionRequest.decision == "DENY").scalar() or 0
    total_approval = (
        db.query(func.count(ActionRequest.id)).filter(ActionRequest.decision == "REQUIRE_APPROVAL").scalar() or 0
    )
    total_pending = db.query(func.count(ApprovalRequest.id)).filter(ApprovalRequest.status == "PENDING").scalar() or 0
    total_actions = db.query(func.count(ActionRequest.id)).scalar() or 0
    alerts_open = db.query(func.count(SecurityAlert.id)).filter(SecurityAlert.status == "OPEN").scalar() or 0
    threats_blocked = (
        db.query(func.count(ActionRequest.id))
        .filter(ActionRequest.decision == "DENY", ActionRequest.threat_level.in_(("HIGH", "CRITICAL"))).scalar() or 0
    )

    return {
        "gateway": "operational" if not kswitch else "kill_switch_active",
        "policy_engine": "operational",
        "audit_logging": "operational",
        "approval_system": "operational",
        "kill_switch_active": kswitch,
        "agents": db.query(func.count(Agent.id)).scalar() or 0,
        "policies": db.query(func.count(Policy.id)).scalar() or 0,
        "actions_processed": total_actions,
        "total_allowed": total_allowed,
        "total_blocked": total_blocked,
        "total_require_approval": total_approval,
        "total_pending": total_pending,
        "alerts_open": alerts_open,
        "threats_blocked": threats_blocked,
        "audit_chain_verified": chain.verified,
        "audit_chain_message": chain.message,
        "audit_chain": chain.to_dict(),
        "llm_providers_configured": llm_providers.configured_providers(),
        "featherless_model": llm_providers.get_featherless_model(),
        "featherless_configured": llm_providers.featherless_available(),
        "llm_provider_setting": llm_providers.get_llm_provider(),
        "version": settings.app_version,
        "environment": settings.app_env,
        "uptime_seconds": int(time.monotonic() - _STARTED_AT),
        "generated_at": now().isoformat() + "Z",
    }


@router.get("/system/metrics")
def system_metrics(user: User = Depends(auth.require_reader), db: Session = Depends(get_db)):
    """Aggregates computed from real ActionRequest / Alert rows for dashboard charts."""
    current = now()
    since = current - dt.timedelta(hours=23)
    since = since.replace(minute=0, second=0, microsecond=0)

    buckets: dict[str, dict[str, int]] = {}
    for index in range(24):
        key = (since + dt.timedelta(hours=index)).strftime("%Y-%m-%dT%H:00")
        buckets[key] = {"hour": key, "ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}

    recent_rows = (
        db.query(ActionRequest.created_at, ActionRequest.decision)
        .filter(ActionRequest.created_at >= since).all()
    )
    for created_at, decision in recent_rows:
        if not created_at:
            continue
        key = created_at.strftime("%Y-%m-%dT%H:00")
        if key in buckets and decision in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
            buckets[key][decision] += 1
    decisions_by_hour = list(buckets.values())

    decision_totals = {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}
    for decision, count in (
        db.query(ActionRequest.decision, func.count(ActionRequest.id)).group_by(ActionRequest.decision).all()
    ):
        if decision in decision_totals:
            decision_totals[decision] = count

    risk_distribution = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for level, count in (
        db.query(ActionRequest.risk_level, func.count(ActionRequest.id))
        .filter(ActionRequest.risk_level.in_(("LOW", "MEDIUM", "HIGH", "CRITICAL")))
        .group_by(ActionRequest.risk_level).all()
    ):
        risk_distribution[level] = count

    tool_rows = (
        db.query(ActionRequest.tool, ActionRequest.decision, func.count(ActionRequest.id))
        .group_by(ActionRequest.tool, ActionRequest.decision).all()
    )
    tool_stats: dict[str, dict] = defaultdict(lambda: {"tool": "", "total": 0, "allowed": 0, "blocked": 0, "approval": 0})
    for tool, decision, count in tool_rows:
        entry = tool_stats[tool or "unknown"]
        entry["tool"] = tool or "unknown"
        entry["total"] += count
        if decision == "ALLOW":
            entry["allowed"] += count
        elif decision == "DENY":
            entry["blocked"] += count
        elif decision == "REQUIRE_APPROVAL":
            entry["approval"] += count
    top_tools = sorted(tool_stats.values(), key=lambda item: -item["total"])[:8]

    threat_rows = (
        db.query(ActionRequest.explainability_json)
        .filter(ActionRequest.threat_level.in_(("LOW", "MEDIUM", "HIGH", "CRITICAL")))
        .order_by(ActionRequest.created_at.desc()).limit(300).all()
    )
    threat_codes: dict[str, int] = defaultdict(int)
    for (raw,) in threat_rows:
        try:
            explain = json.loads(raw or "{}")
            for finding in (explain.get("threat") or {}).get("findings") or []:
                code = str(finding.get("code") or "UNKNOWN")
                threat_codes[code] += 1
        except (TypeError, ValueError):
            continue
    top_threat_codes = [
        {"code": code, "count": count} for code, count in sorted(threat_codes.items(), key=lambda kv: -kv[1])[:8]
    ]

    alerts_by_severity: dict[str, int] = {}
    for severity, count in (
        db.query(SecurityAlert.severity, func.count(SecurityAlert.id))
        .filter(SecurityAlert.status == "OPEN").group_by(SecurityAlert.severity).all()
    ):
        alerts_by_severity[severity] = count

    return {
        "decisions_by_hour": decisions_by_hour,
        "decision_totals": decision_totals,
        "risk_distribution": risk_distribution,
        "top_tools": top_tools,
        "top_threat_codes": top_threat_codes,
        "alerts_open_by_severity": alerts_by_severity,
        "approvals_pending": db.query(func.count(ApprovalRequest.id)).filter(ApprovalRequest.status == "PENDING").scalar() or 0,
        "generated_at": current.isoformat() + "Z",
    }


# ---------------------------------------------------------------------------
# Kill switch
# ---------------------------------------------------------------------------
@router.post("/system/kill-switch")
def set_kill_switch(body: KillSwitchRequest, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    gateway.set_setting(db, "kill_switch", "on" if body.enabled else "off")
    audit.record_event(
        db, event_type="kill_switch_changed", user_id=user.id, decision="ALLOW" if not body.enabled else "DENY",
        message=f"Global kill switch set to {'ON' if body.enabled else 'OFF'} by {user.name}",
    )
    manager.broadcast_sync({
        "event_type": "kill_switch_changed", "enabled": body.enabled, "by": user.name,
        "timestamp": now().isoformat() + "Z",
    })
    return {"kill_switch_active": body.enabled, "updated_by": user.name}


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
@router.get("/tools")
def list_tools(user: User = Depends(auth.require_reader)):
    return tool_registry.catalog()


# ---------------------------------------------------------------------------
# Runtime settings
# ---------------------------------------------------------------------------
def _settings_payload(db: Session) -> dict:
    return {
        "kill_switch_active": gateway.kill_switch_active(db),
        "approval_ttl_hours": gateway.approval_ttl_hours(db),
        "risk_escalation_threshold": gateway.risk_escalation_threshold(db),
        "max_pending_approvals_per_agent": gateway.runtime_int_setting(
            db, "max_pending_approvals_per_agent", settings.max_pending_approvals_per_agent
        ),
        "session_ttl_hours": settings.session_ttl_hours,
        "customer_token_ttl_hours": settings.customer_token_ttl_hours,
        "llm": llm_providers.llm_status(),
        "models": llm_providers.list_curated_models(),
        "environment": settings.app_env,
        "version": settings.app_version,
        "rate_limits": {
            "enabled": settings.rate_limit_enabled,
            "login_per_minute": settings.rate_limit_login,
            "chat_per_minute": settings.rate_limit_chat,
            "gateway_per_minute": settings.rate_limit_gateway,
            "writes_per_minute": settings.rate_limit_writes,
            "llm_per_minute": settings.rate_limit_llm,
        },
    }


@router.get("/system/settings")
def get_settings(user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    return _settings_payload(db)


@router.patch("/system/settings")
def update_settings(body: SettingsUpdateRequest, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    changes: list[str] = []
    for field in ("approval_ttl_hours", "risk_escalation_threshold", "max_pending_approvals_per_agent"):
        value: Optional[int] = getattr(body, field)
        if value is not None:
            gateway.set_setting(db, field, str(value))
            changes.append(f"{field}={value}")
    if changes:
        audit.record_event(
            db, event_type="settings_updated", user_id=user.id, decision="ALLOW",
            message=f"Runtime settings updated by {user.name}: {', '.join(changes)}",
        )
        manager.broadcast_sync({
            "event_type": "settings_updated", "changes": changes, "by": user.name,
            "timestamp": now().isoformat() + "Z",
        })
    return _settings_payload(db)
