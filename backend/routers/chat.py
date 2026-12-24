"""
Customer-facing AI support portal.

Flow: Customer -> signed customer session -> AI planner -> AgentGuard gateway
-> protected company database -> conversational reply.

The customer session token binds every request to one customer id. A token
for cust-1001 can never read or mutate cust-4821's data: the gateway's threat
detector treats a mismatched ``customer_id`` argument as a cross-customer
(IDOR) attempt and hard-blocks it, and the profile endpoint checks the binding
directly.
"""
from __future__ import annotations

import datetime as dt
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

import ai_agent
import auth
import company_database
import gateway
import security
from database import get_db
from models import Agent, now
from schemas import CustomerChatMessageRequest, CustomerSessionRequest
from ws_manager import manager

router = APIRouter(prefix="/chat", tags=["customer-portal"])


def _token_from(request: Request, body_token: Optional[str]) -> Optional[str]:
    return request.headers.get("x-customer-token") or body_token


@router.post("/session")
def create_customer_session(body: CustomerSessionRequest, db: Session = Depends(get_db)):
    """Start a customer portal session bound to one customer id (demo identity assertion)."""
    customer_id = body.customer_id.strip()
    try:
        customer = company_database.get_customer(customer_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Customer not found")
    token, expires_at = security.issue_customer_token(customer_id)
    return {
        "customer_token": token,
        "token_type": "X-Customer-Token",
        "expires_at": expires_at,
        "customer_id": customer_id,
        "customer": {"customer_id": customer_id, "name": customer["name"], "plan": customer["plan"]},
    }


@router.post("/message")
def customer_chat_message(body: CustomerChatMessageRequest, request: Request, db: Session = Depends(get_db)):
    """Customer -> AI Chatbot -> AgentGuard Gateway -> Company Database."""
    raw_token = _token_from(request, body.customer_token)
    bound_customer = security.verify_customer_token(raw_token)
    if not bound_customer:
        raise HTTPException(
            status_code=401,
            detail="A valid customer session token is required. Start a session with POST /chat/session.",
        )
    if body.customer_id and body.customer_id.strip() != bound_customer:
        raise HTTPException(status_code=403, detail="customer_id does not match the authenticated customer session")
    customer_id = bound_customer

    agent_name = "CustomerSupportAgent"
    agent = db.query(Agent).filter(Agent.name == agent_name).first()
    if not agent:
        raise HTTPException(status_code=503, detail=f"System agent '{agent_name}' not found. Please ensure seed data is loaded.")

    # 1. Tool planning (configured LLM provider, or deterministic offline planner)
    t0 = dt.datetime.now(dt.timezone.utc)
    plan = ai_agent.plan_action(
        instruction=body.message, model=body.model, provider=body.provider, default_customer_id=customer_id,
    )
    planning_ms = int((dt.datetime.now(dt.timezone.utc) - t0).total_seconds() * 1000)

    # 2. Forward the candidate tool call through the deterministic gateway.
    #    context.customer_id binds threat detection to this customer (IDOR check).
    context = {
        "reason": body.message,
        "conversation_id": body.conversation_id or "conv-customer-web",
        "customer_id": customer_id,
        "model_used": plan.get("model", "unknown"),
        "provider_used": plan.get("provider", "unknown"),
    }
    gateway_resp = gateway.process_action(
        db, agent, tool=plan["tool"], arguments=plan["arguments"], context=context,
        user_id=customer_id, source="customer_chat",
    )

    # 3. Conversational synthesis from the real verdict
    reply_text = ai_agent.generate_conversational_reply(
        instruction=body.message, planned_tool=plan["tool"], planned_arguments=plan["arguments"],
        gateway_response=gateway_resp, customer_id=customer_id, model=body.model, provider=body.provider,
    )

    # 4. Describe the database impact
    tool_name = plan["tool"]
    is_mutation = tool_name in {
        "refund_customer", "update_customer", "delete_customer", "create_support_ticket", "create_payment",
    }
    if "refund" in tool_name or "payment" in tool_name:
        target_table = "company_transactions"
    elif "ticket" in tool_name:
        target_table = "company_support_tickets"
    elif "order" in tool_name:
        target_table = "company_orders"
    elif "customer" in tool_name:
        target_table = "company_customers"
    else:
        target_table = "company_orders"
    db_impact = {
        "target_table": target_table,
        "mutation_executed": gateway_resp.get("status") == "EXECUTED" and is_mutation,
        "status": gateway_resp.get("status"),
        "data": gateway_resp.get("result"),
    }

    manager.broadcast_sync({
        "event_type": "customer_chat_action",
        "customer_id": customer_id,
        "tool": plan["tool"],
        "decision": gateway_resp.get("decision"),
        "status": gateway_resp.get("status"),
        "risk_score": gateway_resp.get("risk_score"),
        "risk_level": gateway_resp.get("risk_level"),
        "threat_level": gateway_resp.get("threat_level"),
        "timestamp": now().isoformat() + "Z",
    })

    return {
        "reply": reply_text,
        "workflow": {
            "customer": {"customer_id": customer_id, "message": body.message},
            "ai_agent": {
                "agent_name": agent.name,
                "model": plan.get("model"),
                "provider": plan.get("provider"),
                "planning_latency_ms": planning_ms,
                "planned_tool": plan["tool"],
                "planned_arguments": plan["arguments"],
            },
            "agentguard": {
                "request_id": gateway_resp.get("request_id"),
                "action_request_id": gateway_resp.get("action_request_id"),
                "decision": gateway_resp.get("decision"),
                "status": gateway_resp.get("status"),
                "risk_score": gateway_resp.get("risk_score"),
                "risk_level": gateway_resp.get("risk_level"),
                "threat_score": gateway_resp.get("threat_score"),
                "threat_level": gateway_resp.get("threat_level"),
                "reason": gateway_resp.get("reason"),
                "approval_id": gateway_resp.get("approval_id"),
            },
            "company_database": db_impact,
        },
    }


@router.get("/customer-profile/{customer_id}")
def get_customer_profile(
    customer_id: str,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_customer_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    """Full customer profile. Allowed for an operator session or that customer's own token."""
    allowed = False
    raw_session = request.cookies.get(auth.SESSION_COOKIE)
    if raw_session and auth.user_from_session_token(db, raw_session):
        allowed = True
    if not allowed:
        bearer = auth.extract_bearer(authorization)
        if bearer and auth.authenticate_operator_key(db, bearer):
            allowed = True
    if not allowed:
        token_customer = security.verify_customer_token(x_customer_token)
        if token_customer == customer_id:
            allowed = True
        elif token_customer:
            raise HTTPException(status_code=403, detail="This session is not authorized for that customer")
        else:
            raise HTTPException(status_code=401, detail="Authentication required")

    try:
        return company_database.get_customer_full_profile(customer_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Customer not found")
