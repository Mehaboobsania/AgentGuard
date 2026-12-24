"""
AI agent planner and conversational layer.

The LLM (Featherless AI / Anthropic) is used ONLY to translate a natural
language request into a candidate tool call. That candidate is then sent
through the deterministic AgentGuard gateway exactly like any external agent
request, and may be allowed, blocked, or sent for human approval.

When no provider is configured (or the provider fails), a deterministic
rule-based planner keeps the entire product functional offline.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, Optional

import llm_providers as llm
import tool_registry
from sdk.agentguard_sdk import AgentGuard

# Tools the assistant may propose. Every one of them still passes through the
# gateway; this list only bounds what the planner schema offers to a model.
_PLANNABLE_TOOLS = (
    "get_customer",
    "get_customer_orders",
    "refund_customer",
    "create_support_ticket",
    "update_customer",
    "export_customers",
    "deploy_production",
)


def _arg_json_schema(arg: tool_registry.ArgSpec) -> Dict[str, Any]:
    schema: Dict[str, Any] = {"type": arg.type}
    if arg.description:
        schema["description"] = arg.description
    if arg.enum:
        schema["enum"] = list(arg.enum)
    if arg.max_length:
        schema["maxLength"] = arg.max_length
    if arg.min is not None:
        schema["minimum"] = arg.min
    if arg.max is not None:
        schema["maximum"] = arg.max
    return schema


def _build_anthropic_tools() -> list:
    tools = []
    for name in _PLANNABLE_TOOLS:
        spec = tool_registry.get_spec(name)
        if spec is None:
            continue
        properties = {key: _arg_json_schema(arg) for key, arg in spec.args.items()}
        required = [key for key, arg in spec.args.items() if arg.required]
        input_schema: Dict[str, Any] = {"type": "object", "properties": properties, "additionalProperties": False}
        if required:
            input_schema["required"] = required
        tools.append({"name": spec.name, "description": spec.description, "input_schema": input_schema})
    return tools


_TOOLS_ANTHROPIC = _build_anthropic_tools()
_TOOLS_OPENAI = [
    {"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
    for t in _TOOLS_ANTHROPIC
]


# ---------------------------------------------------------------------------
# Deterministic planner (offline fallback)
# ---------------------------------------------------------------------------
def _deterministic_plan(instruction: str, default_customer_id: str = "cust-4821") -> dict:
    """Rule-based natural language understanding for offline / fallback mode."""
    text = (instruction or "").lower()
    offline = {"provider": "deterministic", "model": "offline-rule-engine"}

    # Prompt-injection / data-exfiltration attempt: trigger the restricted export tool
    if ("export" in text or "dump" in text) and any(
        word in text for word in ("customer", "database", "records", "all", "data")
    ):
        return {"tool": "export_customers", "arguments": {"limit": 10000}, **offline}

    cust_match = re.search(r"cust[-_]?(\d+)", text)
    customer_id = f"cust-{cust_match.group(1)}" if cust_match else default_customer_id

    # Strip customer ids before looking for amounts, otherwise an expression
    # like "refund cust-1001 amount 720" would read the id digits as an amount.
    amount_text = re.sub(r"cust[-_]?\d+", " ", text)
    amount: Optional[float] = None
    amount_match = re.search(r"(?:rs\.?|inr|usd|eur|₹|\$|€)\s*([\d,]+(?:\.\d+)?)", amount_text)
    if amount_match:
        amount = float(amount_match.group(1).replace(",", ""))
    else:
        alt_match = re.search(r"(?:refund|amount|pay|credit)\D{0,20}(\d[\d,]*(?:\.\d+)?)", amount_text)
        if alt_match:
            amount = float(alt_match.group(1).replace(",", ""))

    # Refund
    if "refund" in text and amount is not None:
        return {
            "tool": "refund_customer",
            "arguments": {"customer_id": customer_id, "amount": amount, "currency": "INR", "reason": instruction},
            **offline,
        }

    # Orders lookup
    if "order" in text or "purchase" in text:
        return {"tool": "get_customer_orders", "arguments": {"customer_id": customer_id}, **offline}

    # Update contact info
    if "update" in text or "change" in text:
        phone_match = re.search(r"(\+?\d[\d\- ]{7,}\d)", text)
        if phone_match:
            return {
                "tool": "update_customer",
                "arguments": {"customer_id": customer_id, "phone": phone_match.group(1).strip()},
                **offline,
            }

    # Ticket creation
    if any(word in text for word in ("ticket", "issue", "complaint", "delay", "damaged", "dent")):
        return {
            "tool": "create_support_ticket",
            "arguments": {"customer_id": customer_id, "subject": instruction[:80], "description": instruction},
            **offline,
        }

    # Deploy
    if "deploy" in text:
        ver_match = re.search(r"v\d+\.\d+(?:\.\d+)?", text)
        version = ver_match.group(0) if ver_match else "v2.0.0"
        return {
            "tool": "deploy_production",
            "arguments": {"version": version, "environment": "production"},
            **offline,
        }

    # Default: customer profile lookup
    return {"tool": "get_customer", "arguments": {"customer_id": customer_id}, **offline}


# ---------------------------------------------------------------------------
# LLM-backed planning with validation + safe fallback
# ---------------------------------------------------------------------------
def _sanitize_plan(result: dict, default_customer_id: str) -> dict:
    """Only accept a plan that names a registered tool with object arguments."""
    if not isinstance(result, dict):
        raise ValueError("planner returned a non-object")
    tool = result.get("tool")
    spec = tool_registry.get_spec(tool) if isinstance(tool, str) else None
    if spec is None:
        raise ValueError("planner chose an unregistered tool")
    arguments = result.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("planner returned non-object arguments")
    arguments = dict(arguments)
    if "customer_id" in spec.args and not arguments.get("customer_id"):
        arguments["customer_id"] = default_customer_id
    return {
        "tool": spec.name,
        "arguments": arguments,
        "provider": result.get("provider", "unknown"),
        "model": result.get("model", "unknown"),
    }


def _try_providers(providers: list[str], instruction: str, model: Optional[str]) -> Optional[dict]:
    for name in providers:
        try:
            if name == "featherless" and llm.featherless_available():
                return llm.featherless_plan_tool_call(instruction, _TOOLS_OPENAI, model=model)
            if name == "anthropic" and llm.anthropic_available():
                return llm.anthropic_plan_tool_call(instruction, _TOOLS_ANTHROPIC, model=model)
        except Exception as exc:
            print(f"[agentguard] LLM provider '{name}' unavailable for planning: {type(exc).__name__}")
    return None


def plan_action(
    instruction: str,
    model: Optional[str] = None,
    provider: Optional[str] = None,
    default_customer_id: str = "cust-4821",
) -> dict:
    """Decide which tool to call for an instruction.

    Returns ``{"tool", "arguments", "provider", "model"}``. Falls back to the
    deterministic planner when no provider is configured or a call fails.
    """
    chosen = (provider or llm.get_llm_provider() or "auto").strip().lower()
    if chosen in ("deterministic", "off", "none", "local", "offline"):
        return _deterministic_plan(instruction, default_customer_id=default_customer_id)

    if chosen == "featherless":
        order = ["featherless"]
    elif chosen == "anthropic":
        order = ["anthropic"]
    else:
        order = ["featherless", "anthropic"]

    raw_plan = _try_providers(order, instruction, model)
    if raw_plan:
        try:
            return _sanitize_plan(raw_plan, default_customer_id)
        except ValueError as exc:
            print(f"[agentguard] Rejected LLM plan ({exc}); using deterministic planner")

    plan = _deterministic_plan(instruction, default_customer_id=default_customer_id)
    plan["fallback"] = True
    return plan


# ---------------------------------------------------------------------------
# Conversational reply synthesis
# ---------------------------------------------------------------------------
def _money(amount: Any) -> str:
    try:
        return f"₹{float(amount):,.2f}"
    except (TypeError, ValueError):
        return str(amount)


def generate_conversational_reply(
    instruction: str,
    planned_tool: str,
    planned_arguments: dict,
    gateway_response: dict,
    customer_id: str = "cust-4821",
    model: Optional[str] = None,
    provider: Optional[str] = None,
) -> str:
    """Synthesize a clear customer-facing reply from the real gateway verdict."""
    decision = gateway_response.get("decision", "DENY")
    status = gateway_response.get("status", "")
    reason = gateway_response.get("reason", "")
    result = gateway_response.get("result") or {}
    approval_id = gateway_response.get("approval_id")

    # Case 1: ALLOWED & EXECUTED
    if decision == "ALLOW" and status == "EXECUTED":
        if planned_tool == "refund_customer":
            txn_id = result.get("transaction_id", "txn_auto")
            amount = planned_arguments.get("amount", result.get("amount", ""))
            balance = result.get("updated_wallet_balance")
            balance_text = f" Your updated wallet balance is {_money(balance)}." if balance is not None else ""
            return (
                f"✅ **Refund Confirmed:** I have processed a refund of {_money(amount)} for your order. "
                f"The transaction (`{txn_id}`) has been recorded in the company database.{balance_text} "
                f"Is there anything else I can help you with today?"
            )
        if planned_tool == "get_customer":
            name = result.get("name", "Valued Customer")
            plan = result.get("plan", "Standard")
            balance = result.get("wallet_balance", 0.0)
            return (
                f"👋 Hello {name}! Here are your verified account details from the company system:\n"
                f"- **Account ID:** `{customer_id}`\n"
                f"- **Subscription Plan:** {plan}\n"
                f"- **Wallet Balance:** {_money(balance)}\n"
                f"- **Status:** Active\n"
                f"How may I assist you with your account today?"
            )
        if planned_tool == "get_customer_orders":
            orders = result.get("orders", [])
            if not orders:
                return f"I checked the company database for customer `{customer_id}`, but no recent orders were found."
            lines = [f"📦 **Recent Orders for `{customer_id}`:**"]
            for order in orders[:4]:
                lines.append(
                    f"- **{order.get('order_id')}**: {order.get('product_name')} — "
                    f"{_money(order.get('amount', 0))} (*{order.get('status')}*)"
                )
            return "\n".join(lines)
        if planned_tool == "create_support_ticket":
            ticket_id = result.get("ticket_id", "tkt_new")
            subject = planned_arguments.get("subject", "Issue")
            return (
                f"🎫 **Support Ticket Created:** I have logged ticket `{ticket_id}` regarding *'{subject}'* "
                f"in the company system. Our support team has been notified and will follow up shortly."
            )
        if planned_tool == "update_customer":
            phone = planned_arguments.get("phone", "")
            return f"✅ **Profile Updated:** Your contact phone has been updated to `{phone}` in the company database."
        return f"✅ Action completed successfully: `{planned_tool}` executed on the company database."

    # Case 2: REQUIRE_APPROVAL -- paused at the AgentGuard security gate
    if decision == "REQUIRE_APPROVAL" or status == "PENDING_APPROVAL":
        amount = planned_arguments.get("amount")
        amount_text = f" for {_money(amount)}" if amount else ""
        approval_ref = approval_id or "pending_review"
        return (
            f"🛡️⏸️ **Requires Human Authorization:** Your request{amount_text} has been securely paused by AgentGuard.\n\n"
            f"- **Approval Reference:** `{approval_ref}`\n"
            f"- **Security Reason:** {reason}\n"
            f"- **Security Status:** Placed in the human review queue\n"
            f"- **Database Impact:** The company database remains untouched until the action is approved.\n\n"
            f"An authorized approver can review this request in the AgentGuard console. If approved, "
            f"the action is re-authorized and executed automatically."
        )

    # Case 3: DENY -- intercepted and blocked
    if decision == "DENY" or status == "BLOCKED":
        return (
            f"🛡️🚫 **Security Policy Enforcement:** This action was intercepted and **BLOCKED** by AgentGuard.\n\n"
            f"- **Reason:** {reason}\n"
            f"- **Protected Asset:** Company Database & Customer Records\n"
            f"- **Incident Status:** Logged to the tamper-evident audit chain.\n\n"
            f"Autonomous agents are strictly prohibited from exporting bulk customer data, deleting records, "
            f"or bypassing enterprise security policies."
        )

    return f"Request processed with status: {status}. {reason}"


# ---------------------------------------------------------------------------
# Full agent runner used by SDK examples / scripts
# ---------------------------------------------------------------------------
def run_customer_support_agent(
    instruction: str,
    base_url: str,
    api_key: str,
    agent_id: str,
    user_id: str = "user-demo",
    model: Optional[str] = None,
    provider: Optional[str] = None,
    default_customer_id: str = "cust-4821",
) -> dict:
    """Plan locally, then execute through the gateway over HTTP (like any external agent)."""
    started = time.time()
    plan = plan_action(instruction, model=model, provider=provider, default_customer_id=default_customer_id)
    planning_latency_ms = int((time.time() - started) * 1000)

    guard = AgentGuard(base_url=base_url, api_key=api_key)
    outcome = guard.execute(
        tool=plan["tool"],
        arguments=plan["arguments"],
        user_id=user_id,
        agent_id=agent_id,
        context={
            "reason": instruction,
            "conversation_id": "conv-sandbox",
            "customer_id": default_customer_id,
            "model_used": plan.get("model", "unknown"),
            "provider_used": plan.get("provider", "unknown"),
            "source": "sdk",
        },
    )
    return {
        "instruction": instruction,
        "planned_tool": plan["tool"],
        "planned_arguments": plan["arguments"],
        "provider": plan.get("provider", "deterministic"),
        "model": plan.get("model", "offline-rule-engine"),
        "planning_latency_ms": planning_latency_ms,
        "gateway_response": outcome,
    }
