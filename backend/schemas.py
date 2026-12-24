"""Pydantic request/response schemas for the AgentGuard API."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Gateway / actions
# ---------------------------------------------------------------------------
class GatewayActionRequest(BaseModel):
    agent_id: str = ""
    user_id: str = ""
    tool: str = Field(min_length=1, max_length=80)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    context: Dict[str, Any] = Field(default_factory=dict)


class GatewayActionResponse(BaseModel):
    request_id: str
    action_request_id: str
    decision: str
    status: str
    risk_score: int
    risk_level: str
    reason: str
    approval_id: Optional[str] = None
    result: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------------------
# Operators / auth
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    api_key: str = Field(min_length=8, max_length=200)


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------
class AgentCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.-]{1,79}$")
    description: str = Field(default="", max_length=1000)
    owner: str = Field(default="", max_length=120)
    permissions: List[str] = Field(default_factory=list)
    risk_level: str = "MEDIUM"


class AgentUpdate(BaseModel):
    status: Optional[str] = None
    permissions: Optional[List[str]] = None
    description: Optional[str] = None
    owner: Optional[str] = None
    risk_level: Optional[str] = None
    kill_switch: Optional[bool] = None


class CredentialCreateRequest(BaseModel):
    label: str = Field(default="", max_length=80)
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=3650)


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------
class PolicyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=10000)
    agent_id: Optional[str] = None
    tool: str
    effect: str  # ALLOW / DENY / REQUIRE_APPROVAL
    condition_field: str = "always"
    condition_operator: str = "always"
    condition_value: Optional[float] = None
    condition_value_text: Optional[str] = Field(default=None, max_length=500)


class PolicyUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=1000)
    enabled: Optional[bool] = None
    priority: Optional[int] = Field(default=None, ge=1, le=10000)
    agent_id: Optional[str] = None
    tool: Optional[str] = None
    effect: Optional[str] = None
    condition_field: Optional[str] = None
    condition_operator: Optional[str] = None
    condition_value: Optional[float] = None
    condition_value_text: Optional[str] = Field(default=None, max_length=500)


class PolicySimulateRequest(BaseModel):
    agent_id: str
    tool: str = Field(min_length=1, max_length=80)
    arguments: Dict[str, Any] = Field(default_factory=dict)


class PolicyAssistRequest(BaseModel):
    instruction: str = Field(min_length=3, max_length=2000)
    agent_name: Optional[str] = None
    model: Optional[str] = None


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------
class ApprovalDecision(BaseModel):
    approved_by: str = ""  # ignored for authenticated operators; kept for API compatibility
    reason: Optional[str] = Field(default=None, max_length=500)
    note: Optional[str] = Field(default=None, max_length=1000)


# ---------------------------------------------------------------------------
# AI sandbox / LLM
# ---------------------------------------------------------------------------
class AgentRunRequest(BaseModel):
    instruction: str = Field(min_length=1, max_length=4000)
    agent_name: Optional[str] = "CustomerSupportAgent"
    model: Optional[str] = Field(default=None, max_length=120)
    provider: Optional[str] = Field(default=None, max_length=40)


class LLMConfigRequest(BaseModel):
    api_key: Optional[str] = Field(default=None, max_length=300)
    anthropic_api_key: Optional[str] = Field(default=None, max_length=300)
    model: Optional[str] = Field(default=None, max_length=120)
    base_url: Optional[str] = Field(default=None, max_length=300)
    provider: Optional[str] = Field(default=None, max_length=40)


class LLMTestRequest(BaseModel):
    api_key: Optional[str] = Field(default=None, max_length=300)
    base_url: Optional[str] = Field(default=None, max_length=300)


class SecurityAnalysisRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=80)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    instruction: str = Field(default="", max_length=4000)
    agent_name: str = Field(default="", max_length=80)
    model: Optional[str] = Field(default=None, max_length=120)


# ---------------------------------------------------------------------------
# Customer portal
# ---------------------------------------------------------------------------
class CustomerSessionRequest(BaseModel):
    customer_id: str = Field(min_length=2, max_length=40)


class CustomerChatMessageRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    customer_id: Optional[str] = Field(default=None, max_length=40)
    customer_token: Optional[str] = Field(default=None, max_length=400)
    conversation_id: Optional[str] = Field(default="conv-customer-web", max_length=80)
    model: Optional[str] = Field(default=None, max_length=120)
    provider: Optional[str] = Field(default=None, max_length=40)


class CustomerChatMessageResponse(BaseModel):
    reply: str
    workflow: Dict[str, Any]


# ---------------------------------------------------------------------------
# System
# ---------------------------------------------------------------------------
class KillSwitchRequest(BaseModel):
    enabled: bool


class SettingsUpdateRequest(BaseModel):
    approval_ttl_hours: Optional[int] = Field(default=None, ge=1, le=720)
    risk_escalation_threshold: Optional[int] = Field(default=None, ge=50, le=101)
    max_pending_approvals_per_agent: Optional[int] = Field(default=None, ge=1, le=1000)
