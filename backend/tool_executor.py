"""
Maps tool names to the protected-service functions that perform the action.

This module is the ONLY place tool names are wired to real service functions.
It is called exclusively by the gateway after authentication, validation,
threat detection, policy evaluation, risk scoring, and (where required)
human approval have all succeeded.

Defense in depth: arguments are re-validated here against the registry before
any service is touched, and unexpected failures are surfaced as safe errors.
"""
from __future__ import annotations

import logging
from typing import Any

import company_database
import tool_registry
from mock_services import communication_service, customer_db, git_service, payment_service

logger = logging.getLogger("agentguard.executor")


class ToolExecutionError(Exception):
    """Safe, user-facing execution failure. Internal details are logged only."""

    def __init__(self, message: str):
        super().__init__(message)
        self.safe_message = message


def _unavailable(_tool: str) -> dict:
    raise ToolExecutionError("This operation is not available in the protected demo environment (failed closed).")


def execute_tool(tool: str, arguments: dict[str, Any]) -> dict:
    spec = tool_registry.get_spec(tool)
    if spec is None:
        raise ToolExecutionError("Unknown tool")
    cleaned, errors = tool_registry.validate_arguments(spec, arguments)
    if errors:
        raise ToolExecutionError("Invalid tool arguments: " + "; ".join(errors[:3]))

    try:
        if tool == "get_customer":
            return customer_db.get_customer(cleaned["customer_id"])
        if tool == "get_customer_orders":
            return {"orders": company_database.get_customer_orders(cleaned["customer_id"])}
        if tool == "update_customer":
            args = dict(cleaned)
            customer_id = args.pop("customer_id")
            return customer_db.update_customer(customer_id, **args)
        if tool == "export_customers":
            return {"records": customer_db.export_customers(cleaned["limit"])}
        if tool == "delete_customer":
            return customer_db.delete_customer(cleaned["customer_id"])

        if tool == "create_support_ticket":
            return company_database.create_support_ticket(
                cleaned["customer_id"], cleaned["subject"], cleaned["description"], cleaned["priority"],
            )
        if tool == "send_customer_email":
            return communication_service.send_customer_email(
                cleaned["customer_id"], cleaned["subject"], cleaned["body"],
            )
        if tool == "send_message":
            return communication_service.send_message(cleaned["channel"], cleaned["text"])

        if tool == "refund_customer":
            return payment_service.refund_customer(
                cleaned["customer_id"], cleaned["amount"], cleaned["currency"], cleaned["reason"],
            )
        if tool == "get_invoice":
            return payment_service.get_invoice(cleaned["invoice_id"])
        if tool == "create_payment":
            return payment_service.create_payment(cleaned["recipient"], cleaned["amount"], cleaned["currency"])
        if tool == "get_payment":
            return payment_service.get_payment(cleaned["payment_id"])
        if tool == "export_financial_records":
            return payment_service.export_all_financial_records()

        if tool == "read_repository":
            return git_service.read_repository(cleaned["repo"])
        if tool == "create_branch":
            return git_service.create_branch(cleaned["repo"], cleaned["branch_name"])
        if tool == "create_pull_request":
            return git_service.create_pull_request(cleaned["repo"], cleaned["branch_name"], cleaned["title"])
        if tool == "deploy_production":
            return git_service.deploy_production(cleaned["version"])

        if tool in {
            "delete_production_database", "disable_security_controls",
            "modify_security_settings", "modify_accounting_configuration",
        }:
            return _unavailable(tool)
    except ToolExecutionError:
        raise
    except ValueError as exc:
        # Domain validation errors (e.g. customer not found) carry safe messages.
        raise ToolExecutionError(str(exc)[:200]) from exc
    except Exception as exc:  # pragma: no cover - defensive boundary
        logger.exception("Tool '%s' raised an unexpected error", tool)
        raise ToolExecutionError("Tool execution failed inside the protected service") from exc

    raise ToolExecutionError("Unknown tool")
