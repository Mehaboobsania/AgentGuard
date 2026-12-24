"""
SQLAlchemy models for AgentGuard.

Control-plane entities:
  User, AdminSession, Agent, AgentCredential, Policy, Tool, ActionRequest,
  PolicyEvaluation, RiskAssessment, ApprovalRequest, AuditEvent,
  SecurityAlert, SystemSetting.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from database import Base


def gen_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def now() -> dt.datetime:
    """Naive UTC timestamp (all persisted timestamps are UTC)."""
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def _safe_json(raw: str | None, fallback):
    try:
        value = json.loads(raw or "")
        return value if isinstance(value, type(fallback)) else fallback
    except (TypeError, ValueError):
        return fallback


class User(Base):
    """Console operator (admin, approver, or auditor)."""

    __tablename__ = "users"
    id = Column(String, primary_key=True, default=lambda: gen_id("user"))
    name = Column(String, nullable=False)
    role = Column(String, default="auditor", nullable=False)  # admin / approver / auditor
    api_key_hash = Column(String, nullable=True, index=True)
    key_prefix = Column(String, default="")
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=now)
    last_login_at = Column(DateTime, nullable=True)


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    id = Column(String, primary_key=True, default=lambda: gen_id("sess"))
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    token_hash = Column(String, nullable=False, unique=True, index=True)
    created_at = Column(DateTime, default=now)
    expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    ip_address = Column(String, default="")
    user_agent = Column(String, default="")


class Agent(Base):
    __tablename__ = "agents"
    id = Column(String, primary_key=True, default=lambda: gen_id("agent"))
    name = Column(String, unique=True, nullable=False)
    description = Column(Text, default="")
    owner = Column(String, default="")
    status = Column(String, default="ACTIVE", nullable=False)  # ACTIVE / DISABLED / REVOKED
    risk_level = Column(String, default="LOW")
    # comma-separated resource.action permission strings, e.g. "customer.read,ticket.create"
    permissions = Column(Text, default="")
    # per-agent emergency stop; blocks only this agent while set
    kill_switch = Column(Boolean, default=False, nullable=False)
    metadata_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=now)
    updated_at = Column(DateTime, default=now, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)

    credentials = relationship("AgentCredential", back_populates="agent")

    def permission_list(self) -> list[str]:
        return [p.strip() for p in (self.permissions or "").split(",") if p.strip()]

    def has_permission(self, perm: str) -> bool:
        return perm in self.permission_list()

    def set_permissions(self, perms: list[str]) -> None:
        self.permissions = ",".join(dict.fromkeys(p.strip() for p in perms if p.strip()))

    def is_blocked(self) -> bool:
        return self.status != "ACTIVE" or bool(self.kill_switch)


class AgentCredential(Base):
    """API key credential for an agent. Only a SHA-256 hash is stored, never the raw key."""

    __tablename__ = "agent_credentials"
    id = Column(String, primary_key=True, default=lambda: gen_id("cred"))
    agent_id = Column(String, ForeignKey("agents.id"), nullable=False, index=True)
    key_hash = Column(String, nullable=False, index=True)
    key_prefix = Column(String, nullable=False)
    label = Column(String, default="")
    created_at = Column(DateTime, default=now)
    last_used_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    revoked = Column(Boolean, default=False, nullable=False)
    revoked_at = Column(DateTime, nullable=True)

    agent = relationship("Agent", back_populates="credentials")

    @staticmethod
    def hash_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def is_usable(self, at: dt.datetime | None = None) -> bool:
        at = at or now()
        if self.revoked:
            return False
        if self.expires_at is not None and self.expires_at <= at:
            return False
        return True


class Policy(Base):
    """
    A single authorization rule.

    agent_id = NULL  -> applies to all agents
    tool             -> tool/action name this policy governs (e.g. "refund_customer")
    effect           -> ALLOW | DENY | REQUIRE_APPROVAL
    condition        -> optional predicate over the tool arguments:
                        field, operator, numeric value and/or text value.
    Priority only controls display/evaluation order; DENY always wins.
    """

    __tablename__ = "policies"
    id = Column(String, primary_key=True, default=lambda: gen_id("policy"))
    name = Column(String, nullable=False)
    description = Column(Text, default="")
    enabled = Column(Boolean, default=True, nullable=False)
    priority = Column(Integer, default=100, nullable=False)
    agent_id = Column(String, ForeignKey("agents.id"), nullable=True)
    tool = Column(String, nullable=False)
    effect = Column(String, nullable=False)  # ALLOW / DENY / REQUIRE_APPROVAL
    condition_field = Column(String, default="always", nullable=False)
    condition_operator = Column(String, default="always", nullable=False)
    condition_value = Column(Float, nullable=True)
    condition_value_text = Column(String, nullable=True)
    created_by = Column(String, default="")
    created_at = Column(DateTime, default=now)
    updated_at = Column(DateTime, default=now, nullable=True)


class ActionRequest(Base):
    __tablename__ = "action_requests"
    id = Column(String, primary_key=True, default=lambda: gen_id("req"))
    request_id = Column(String, index=True)
    agent_id = Column(String, ForeignKey("agents.id"), index=True)
    user_id = Column(String, default="")
    tool = Column(String, nullable=False)
    arguments_json = Column(Text, default="{}")
    context_json = Column(Text, default="{}")
    reason = Column(Text, default="")
    source = Column(String, default="gateway")
    decision = Column(String, default="PENDING")  # ALLOW / DENY / REQUIRE_APPROVAL / PENDING
    status = Column(String, default="RECEIVED", index=True)
    # RECEIVED / EXECUTED / BLOCKED / WAITING_APPROVAL / DENIED / FAILED / EXPIRED
    risk_score = Column(Integer, default=0)
    risk_level = Column(String, default="")
    threat_score = Column(Integer, default=0)
    threat_level = Column(String, default="")
    explainability_json = Column(Text, default="{}")
    result_json = Column(Text, default="{}")
    error = Column(Text, default="")
    duration_ms = Column(Integer, default=0)
    created_at = Column(DateTime, default=now, index=True)
    executed_at = Column(DateTime, nullable=True)

    def arguments(self) -> dict:
        return _safe_json(self.arguments_json, {})

    def context(self) -> dict:
        return _safe_json(self.context_json, {})

    def explainability(self) -> dict:
        return _safe_json(self.explainability_json, {})

    def result(self) -> dict:
        return _safe_json(self.result_json, {})


class PolicyEvaluation(Base):
    __tablename__ = "policy_evaluations"
    id = Column(String, primary_key=True, default=lambda: gen_id("eval"))
    action_request_id = Column(String, ForeignKey("action_requests.id"), index=True)
    policy_id = Column(String, nullable=True)
    policy_name = Column(String, default="")
    matched = Column(Boolean, default=False)
    effect = Column(String, default="")
    explanation = Column(Text, default="")
    created_at = Column(DateTime, default=now)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    id = Column(String, primary_key=True, default=lambda: gen_id("risk"))
    action_request_id = Column(String, ForeignKey("action_requests.id"), index=True)
    score = Column(Integer, default=0)
    level = Column(String, default="LOW")
    threat_score = Column(Integer, default=0)
    threat_level = Column(String, default="LOW")
    factors_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=now)

    def factors(self) -> list:
        return _safe_json(self.factors_json, [])


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    id = Column(String, primary_key=True, default=lambda: gen_id("appr"))
    action_request_id = Column(String, ForeignKey("action_requests.id"), index=True)
    requested_by_agent = Column(String, default="")
    requested_by_user = Column(String, default="")
    action = Column(String, default="")
    arguments_json = Column(Text, default="{}")
    reason = Column(Text, default="")
    risk_score = Column(Integer, default=0)
    risk_level = Column(String, default="LOW")
    status = Column(String, default="PENDING", index=True)
    # PENDING / APPROVING / APPROVED / DENIED / EXPIRED
    requested_at = Column(DateTime, default=now)
    expires_at = Column(DateTime, nullable=True)
    approved_by = Column(String, nullable=True)
    approved_at = Column(DateTime, nullable=True)
    consumed_at = Column(DateTime, nullable=True)
    rejection_reason = Column(Text, nullable=True)
    decision_note = Column(Text, nullable=True)

    def arguments(self) -> dict:
        return _safe_json(self.arguments_json, {})


class AuditEvent(Base):
    """
    Tamper-evident audit log. Each event's hash is calculated from its full
    content plus the previous event's hash, forming a hash chain -- any edit
    to historical data breaks the chain from that point forward.

    ``seq`` is the true ordering key (monotonic autoincrement). ``created_at``
    can tie under fast execution, so the chain always walks events in seq order.
    """

    __tablename__ = "audit_events"
    seq = Column(Integer, primary_key=True, autoincrement=True)
    id = Column(String, unique=True, index=True, default=lambda: gen_id("evt"))
    request_id = Column(String, index=True, default="")
    event_type = Column(String, nullable=False)
    agent_id = Column(String, default="")
    agent_name = Column(String, default="")
    user_id = Column(String, default="")
    tool = Column(String, default="")
    resource = Column(String, default="")
    arguments_json = Column(Text, default="{}")
    decision = Column(String, default="")
    risk_score = Column(Integer, default=0)
    risk_level = Column(String, default="")
    threat_score = Column(Integer, default=0)
    policies_triggered = Column(Text, default="")
    execution_status = Column(String, default="")
    approver = Column(String, default="")
    result_json = Column(Text, default="{}")
    message = Column(Text, default="")
    previous_event_hash = Column(String, default="", unique=True)
    current_event_hash = Column(String, default="")
    created_at = Column(DateTime, default=now)

    def _timestamp(self) -> str:
        if not self.created_at:
            return ""
        return self.created_at.strftime("%Y-%m-%dT%H:%M:%S.%f")

    def compute_hash(self) -> str:
        payload = json.dumps(
            {
                "id": self.id or "",
                "request_id": self.request_id or "",
                "event_type": self.event_type or "",
                "agent_id": self.agent_id or "",
                "agent_name": self.agent_name or "",
                "user_id": self.user_id or "",
                "tool": self.tool or "",
                "resource": self.resource or "",
                "arguments_json": self.arguments_json or "",
                "decision": self.decision or "",
                "risk_score": self.risk_score or 0,
                "risk_level": self.risk_level or "",
                "threat_score": self.threat_score or 0,
                "policies_triggered": self.policies_triggered or "",
                "execution_status": self.execution_status or "",
                "approver": self.approver or "",
                "result_json": self.result_json or "",
                "message": self.message or "",
                "created_at": self._timestamp(),
                "previous_event_hash": self.previous_event_hash or "",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Tool(Base):
    """Registry of protected tools and their sensitivity classification."""

    __tablename__ = "tools"
    id = Column(String, primary_key=True, default=lambda: gen_id("tool"))
    name = Column(String, unique=True, nullable=False)
    resource_action = Column(String, nullable=False)
    data_classification = Column(String, default="INTERNAL")  # PUBLIC/INTERNAL/CONFIDENTIAL/RESTRICTED
    destructive = Column(Boolean, default=False)
    mutating = Column(Boolean, default=False)
    risk_base = Column(Integer, default=20)
    category = Column(String, default="general")
    description = Column(Text, default="")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id = Column(String, primary_key=True, default=lambda: gen_id("alert"))
    alert_type = Column(String, nullable=False, index=True)
    severity = Column(String, default="MEDIUM", nullable=False)  # LOW / MEDIUM / HIGH / CRITICAL
    title = Column(String, nullable=False)
    description = Column(Text, default="")
    agent_id = Column(String, default="")
    agent_name = Column(String, default="")
    request_id = Column(String, default="")
    tool = Column(String, default="")
    status = Column(String, default="OPEN", index=True)  # OPEN / ACKNOWLEDGED
    metadata_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=now, index=True)
    acknowledged_by = Column(String, nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)


class SystemSetting(Base):
    __tablename__ = "system_settings"
    key = Column(String, primary_key=True)
    value = Column(Text, default="")
    encrypted = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=now, nullable=True)
