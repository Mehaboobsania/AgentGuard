"""AI sandbox runner, LLM provider configuration, prompt analysis, and demo scenarios."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

import ai_agent
import audit
import auth
import demo
import gateway
import llm_providers
from database import get_db
from models import Agent, User, now
from schemas import AgentRunRequest, LLMConfigRequest, LLMTestRequest, SecurityAnalysisRequest
from ws_manager import manager

router = APIRouter(tags=["ai"])

_VALID_PROVIDER_SETTINGS = {"auto", "featherless", "anthropic", "off", "deterministic"}


@router.post("/agent/run")
def run_agent_action(body: AgentRunRequest, user: User = Depends(auth.require_approver), db: Session = Depends(get_db)):
    """Run a system agent on a natural-language instruction through the real gateway."""
    agent_name = body.agent_name or "CustomerSupportAgent"
    agent = db.query(Agent).filter((Agent.name == agent_name) | (Agent.id == agent_name)).first()
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_name}' not found")

    plan = ai_agent.plan_action(body.instruction, model=body.model, provider=body.provider)
    context = {
        "reason": body.instruction,
        "instruction": body.instruction,
        "conversation_id": "conv-sandbox",
        "model_used": plan.get("model", "unknown"),
        "provider_used": plan.get("provider", "unknown"),
        "source": "sandbox",
    }
    result = gateway.process_action(
        db, agent, tool=plan["tool"], arguments=plan["arguments"], context=context,
        user_id=user.name, source="sandbox",
    )
    return {
        "instruction": body.instruction,
        "agent": agent.name,
        "planned_tool": plan["tool"],
        "planned_arguments": plan["arguments"],
        "model": plan.get("model"),
        "provider": plan.get("provider"),
        "fallback": bool(plan.get("fallback", False)),
        "gateway_response": result,
    }


@router.get("/llm/models")
def get_llm_models(user: User = Depends(auth.require_reader)):
    return {
        "active_model": llm_providers.get_featherless_model(),
        "active_provider": llm_providers.get_llm_provider(),
        "base_url": llm_providers.get_featherless_base_url(),
        "is_featherless_configured": llm_providers.featherless_available(),
        "models": llm_providers.list_curated_models(),
    }


@router.get("/llm/config")
def get_llm_config(user: User = Depends(auth.require_reader)):
    """Get active LLM provider configuration (API keys are always masked)."""
    status = llm_providers.llm_status()
    return {
        "featherless_configured": status["featherless_configured"],
        "featherless_api_key_masked": status["featherless_api_key_masked"],
        "featherless_model": status["featherless_model"],
        "featherless_base_url": status["featherless_base_url"],
        "llm_provider": status["provider_setting"],
        "anthropic_configured": status["anthropic_configured"],
        "configured_providers": status["configured_providers"],
        "circuits": status["circuits"],
    }


@router.post("/llm/config")
def update_llm_config(body: LLMConfigRequest, user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    """Update LLM provider settings. API keys are encrypted at rest and never returned."""
    updates: dict[str, Optional[str]] = {}
    if body.api_key is not None:
        updates["featherless_api_key"] = body.api_key.strip() or ""
    if body.anthropic_api_key is not None:
        updates["anthropic_api_key"] = body.anthropic_api_key.strip() or ""
    if body.model is not None:
        if not body.model.strip():
            raise HTTPException(status_code=400, detail="model cannot be empty")
        updates["featherless_model"] = body.model.strip()
    if body.base_url is not None:
        base_url = body.base_url.strip().rstrip("/")
        if base_url and not (base_url.startswith("https://") or base_url.startswith("http://")):
            raise HTTPException(status_code=400, detail="base_url must start with http:// or https://")
        updates["featherless_base_url"] = base_url
    if body.provider is not None:
        provider = body.provider.strip().lower()
        if provider not in _VALID_PROVIDER_SETTINGS:
            raise HTTPException(status_code=400, detail=f"provider must be one of: {', '.join(sorted(_VALID_PROVIDER_SETTINGS))}")
        updates["llm_provider"] = provider

    if updates:
        llm_providers.update_runtime_config(db, **updates)
        changed = ", ".join(sorted(k for k in updates if not k.endswith("_api_key")))
        if any(k.endswith("_api_key") for k in updates):
            changed = (changed + ", api_key" if changed else "api_key")
        audit.record_event(
            db, event_type="llm_config_updated", user_id=user.id, decision="ALLOW",
            message=f"LLM configuration updated by {user.name}: {changed}",
        )
        manager.broadcast_sync({
            "event_type": "llm_config_updated", "active_model": llm_providers.get_featherless_model(),
            "timestamp": now().isoformat() + "Z",
        })
    return {"status": "updated", "config": get_llm_config(user)}


@router.post("/llm/test")
def test_llm_connection(body: LLMTestRequest, user: User = Depends(auth.require_admin)):
    """Test connectivity to Featherless AI (admin only, rate limited)."""
    return llm_providers.test_featherless_connection(api_key=body.api_key, base_url=body.base_url)


@router.post("/security/analyze-prompt")
def analyze_prompt(body: SecurityAnalysisRequest, user: User = Depends(auth.require_reader)):
    """Deterministic threat analysis, optionally enriched with an LLM narrative."""
    return llm_providers.featherless_security_analysis(
        tool=body.tool, arguments=body.arguments, instruction=body.instruction or "",
        agent_name=body.agent_name or "", model=body.model,
    )


@router.post("/demo/run/{scenario}")
def run_demo_scenario(scenario: str, user: User = Depends(auth.require_approver), db: Session = Depends(get_db)):
    fn = demo.SCENARIOS.get(scenario)
    if not fn:
        raise HTTPException(
            status_code=404,
            detail=f"unknown scenario '{scenario}'. Options: {', '.join(sorted(demo.SCENARIOS))}",
        )
    return fn(db)
