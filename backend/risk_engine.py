"""
Deterministic risk scoring.

This never uses an LLM. Given a tool, its arguments, the calling agent, the
threat-detection report, and recent behaviour, it produces a 0-100 score from
fixed, explainable factors. The same inputs always produce the same score, and
every factor is returned to the caller so decisions are traceable.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

import tool_registry

THRESHOLD_HIGH = 60
THRESHOLD_CRITICAL = 80
THRESHOLD_MEDIUM = 30

_DESTRUCTIVE_POINTS = 25
_CLASSIFICATION_POINTS = {"PUBLIC": 0, "INTERNAL": 0, "CONFIDENTIAL": 10, "RESTRICTED": 20}
_OUTBOUND_TOOLS = {"send_customer_email", "send_message"}


@dataclass
class RiskFactor:
    factor: str
    category: str
    points: int
    explanation: str

    def to_dict(self) -> dict:
        return {"factor": self.factor, "category": self.category, "points": self.points, "explanation": self.explanation}


@dataclass
class RiskResult:
    score: int
    level: str
    factors: list[RiskFactor] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "level": self.level, "factors": [f.to_dict() for f in self.factors]}


def level_for(score: int) -> str:
    if score >= THRESHOLD_CRITICAL:
        return "CRITICAL"
    if score >= THRESHOLD_HIGH:
        return "HIGH"
    if score >= THRESHOLD_MEDIUM:
        return "MEDIUM"
    return "LOW"


def assess_risk(
    tool: str,
    arguments: dict[str, Any] | None,
    agent=None,
    threat_report=None,
    behavior: dict[str, int] | None = None,
) -> RiskResult:
    arguments = arguments if isinstance(arguments, dict) else {}
    spec = tool_registry.get_spec(tool)
    factors: list[RiskFactor] = []

    base = spec.risk_base if spec else 50
    factors.append(RiskFactor(
        "Base action sensitivity", "operation",
        base, f"Baseline weight for tool '{tool}'" + ("" if spec else " (unregistered tool)"),
    ))
    score = base

    if spec:
        classification_points = _CLASSIFICATION_POINTS.get(spec.classification, 0)
        if classification_points:
            factors.append(RiskFactor(
                "Data classification", "data",
                classification_points, f"Tool handles {spec.classification} data",
            ))
            score += classification_points

        if spec.destructive:
            factors.append(RiskFactor(
                "Destructive action", "impact",
                _DESTRUCTIVE_POINTS, "Action can cause irreversible data loss",
            ))
            score += _DESTRUCTIVE_POINTS

    amount = arguments.get("amount")
    if isinstance(amount, (int, float)) and not isinstance(amount, bool) and math.isfinite(amount):
        if amount > 50_000:
            pts, band = 30, "above 50,000"
        elif amount > 5_000:
            pts, band = 20, "above 5,000"
        elif amount > 1_000:
            pts, band = 8, "above 1,000"
        else:
            pts, band = 0, ""
        if pts:
            factors.append(RiskFactor(
                "Financial amount", "transaction",
                pts, f"Transaction amount is {band}",
            ))
            score += pts

    environment = str(arguments.get("environment", "") or "").lower()
    if environment == "production" or tool == "deploy_production":
        factors.append(RiskFactor(
            "Production environment", "impact",
            15, "Targets the production environment",
        ))
        score += 15

    limit = arguments.get("limit")
    if (spec and spec.bulk) or (isinstance(limit, (int, float)) and not isinstance(limit, bool) and limit > 100):
        factors.append(RiskFactor(
            "Bulk operation", "scale",
            20, "Touches a bulk set of records",
        ))
        score += 20

    if tool in _OUTBOUND_TOOLS:
        factors.append(RiskFactor(
            "Outbound communication", "exposure",
            5, "Content leaves the organization boundary",
        ))
        score += 5

    if agent is not None:
        if str(getattr(agent, "risk_level", "")).upper() == "HIGH":
            factors.append(RiskFactor(
                "Agent risk profile", "agent",
                5, f"Agent '{getattr(agent, 'name', '')}' is registered as HIGH risk",
            ))
            score += 5
        permission_count = len(agent.permission_list()) if hasattr(agent, "permission_list") else 0
        if permission_count > 6:
            factors.append(RiskFactor(
                "Broad permission footprint", "agent",
                5, f"Agent holds {permission_count} permissions",
            ))
            score += 5

    # Threat-detection contribution, capped so a single noisy rule cannot hide other factors.
    if threat_report is not None and getattr(threat_report, "findings", None):
        remaining = 60
        for finding in sorted(threat_report.findings, key=lambda f: -f.score):
            if remaining <= 0:
                break
            pts = min(finding.score, remaining)
            remaining -= pts
            factors.append(RiskFactor(
                f"Threat indicator: {finding.code}", "threat",
                pts, finding.message,
            ))
            score += pts

    if behavior:
        recent_blocks = int(behavior.get("recent_blocks", 0) or 0)
        if recent_blocks >= 3:
            factors.append(RiskFactor(
                "Behavioral anomaly", "behaviour",
                10, f"{recent_blocks} blocked requests in the recent window",
            ))
            score += 10
        recent_actions = int(behavior.get("recent_actions", 0) or 0)
        if recent_actions > 50:
            factors.append(RiskFactor(
                "High request velocity", "behaviour",
                5, f"{recent_actions} requests in the recent window",
            ))
            score += 5

    score = max(0, min(100, int(round(score))))
    return RiskResult(score=score, level=level_for(score), factors=factors)
