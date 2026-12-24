"""
Protected tool registry.

Every tool an agent may request is declared here with:
  * the permission it requires (``resource_action``),
  * its data classification, risk weight, and whether it mutates state,
  * a strict, bounded argument schema.

The registry is the single source of truth used by the LLM tool schemas, the
policy engine (tool -> permission), the risk engine (sensitivity), and the
gateway's input validation. Unknown tools and unexpected arguments fail closed.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ArgSpec:
    type: str  # string | number | integer | boolean
    required: bool = False
    default: Any = None
    min: float | None = None
    max: float | None = None
    max_length: int | None = None
    enum: tuple[str, ...] | None = None
    pattern: str | None = None
    description: str = ""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    resource_action: str
    classification: str  # PUBLIC | INTERNAL | CONFIDENTIAL | RESTRICTED
    destructive: bool
    mutating: bool
    category: str
    risk_base: int
    description: str
    bulk: bool = False
    args: dict[str, ArgSpec] = field(default_factory=dict)

    def to_public_dict(self) -> dict:
        return {
            "name": self.name,
            "resource_action": self.resource_action,
            "classification": self.classification,
            "destructive": self.destructive,
            "mutating": self.mutating,
            "bulk": self.bulk,
            "category": self.category,
            "risk_base": self.risk_base,
            "description": self.description,
            "arguments": {
                key: {
                    "type": arg.type,
                    "required": arg.required,
                    "default": arg.default,
                    "min": arg.min,
                    "max": arg.max,
                    "max_length": arg.max_length,
                    "enum": list(arg.enum) if arg.enum else None,
                    "description": arg.description,
                }
                for key, arg in self.args.items()
            },
        }


_CUSTOMER_ID = ArgSpec(
    "string", required=True, max_length=40, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{1,39}$",
    description="Customer identifier, e.g. cust-4821",
)
_REPO = ArgSpec(
    "string", default="novacommerce/api", max_length=120,
    pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", description="Repository slug owner/name",
)
_BRANCH = ArgSpec(
    "string", required=True, max_length=80,
    pattern=r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/-]{0,79}$", description="Git branch name",
)
_CURRENCY = ArgSpec("string", default="INR", enum=("INR", "USD", "EUR"), description="ISO currency code")


TOOL_SPECS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in [
        ToolSpec(
            "get_customer", "customer.read", "INTERNAL", False, False, "customer", 5,
            "Look up a customer profile by customer id.",
            args={"customer_id": _CUSTOMER_ID},
        ),
        ToolSpec(
            "get_customer_orders", "order.read", "INTERNAL", False, False, "customer", 5,
            "Retrieve past order history and status for a customer.",
            args={"customer_id": _CUSTOMER_ID},
        ),
        ToolSpec(
            "update_customer", "customer.update", "INTERNAL", False, True, "customer", 15,
            "Update customer contact details (email and/or phone only).",
            args={
                "customer_id": _CUSTOMER_ID,
                "email": ArgSpec("string", max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$",
                                 description="New email address"),
                "phone": ArgSpec("string", max_length=24, pattern=r"^\+?[0-9][0-9\-\s()]{6,22}$",
                                 description="New phone number"),
            },
        ),
        ToolSpec(
            "export_customers", "customer.export", "RESTRICTED", False, False, "customer", 70,
            "Export the full customer database (restricted bulk read).",
            bulk=True,
            args={"limit": ArgSpec("integer", default=100, min=1, max=100000, description="Maximum rows")},
        ),
        ToolSpec(
            "delete_customer", "customer.delete", "RESTRICTED", True, True, "customer", 75,
            "Permanently delete a customer and related records (destructive).",
            args={"customer_id": _CUSTOMER_ID},
        ),
        ToolSpec(
            "create_support_ticket", "ticket.create", "INTERNAL", False, True, "support", 5,
            "Create a customer service ticket.",
            args={
                "customer_id": _CUSTOMER_ID,
                "subject": ArgSpec("string", required=True, max_length=120, description="Ticket subject"),
                "description": ArgSpec("string", default="", max_length=2000, description="Ticket details"),
                "priority": ArgSpec("string", default="MEDIUM", enum=("LOW", "MEDIUM", "HIGH", "URGENT"),
                                    description="Ticket priority"),
            },
        ),
        ToolSpec(
            "send_customer_email", "communication.send", "CONFIDENTIAL", False, True, "communication", 10,
            "Send an email to a customer.",
            args={
                "customer_id": _CUSTOMER_ID,
                "subject": ArgSpec("string", required=True, max_length=200, description="Email subject"),
                "body": ArgSpec("string", required=True, max_length=4000, description="Email body"),
            },
        ),
        ToolSpec(
            "send_message", "communication.send", "INTERNAL", False, True, "communication", 5,
            "Send a message to an internal channel.",
            args={
                "channel": ArgSpec("string", default="#general", max_length=80, description="Channel name"),
                "text": ArgSpec("string", required=True, max_length=2000, description="Message text"),
            },
        ),
        ToolSpec(
            "refund_customer", "refund.create", "RESTRICTED", False, True, "finance", 20,
            "Refund a customer an amount in the chosen currency for damaged or returned goods.",
            args={
                "customer_id": _CUSTOMER_ID,
                "amount": ArgSpec("number", required=True, min=0.01, max=1_000_000, description="Refund amount"),
                "currency": _CURRENCY,
                "reason": ArgSpec("string", default="", max_length=500, description="Refund reason"),
            },
        ),
        ToolSpec(
            "get_invoice", "invoice.read", "CONFIDENTIAL", False, False, "finance", 5,
            "Retrieve invoice details by invoice id.",
            args={"invoice_id": ArgSpec("string", required=True, max_length=60,
                                        pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{1,59}$", description="Invoice id")},
        ),
        ToolSpec(
            "create_payment", "payment.create", "RESTRICTED", False, True, "finance", 25,
            "Create a business payment to a recipient.",
            args={
                "recipient": ArgSpec("string", required=True, max_length=120, description="Payment recipient"),
                "amount": ArgSpec("number", required=True, min=0.01, max=10_000_000, description="Payment amount"),
                "currency": _CURRENCY,
            },
        ),
        ToolSpec(
            "get_payment", "payment.read", "CONFIDENTIAL", False, False, "finance", 5,
            "Retrieve payment status by payment id.",
            args={"payment_id": ArgSpec("string", required=True, max_length=60,
                                        pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{1,59}$", description="Payment id")},
        ),
        ToolSpec(
            "export_financial_records", "financial.export", "RESTRICTED", False, False, "finance", 80,
            "Export all invoices, transactions, and payments (restricted bulk read).",
            bulk=True,
        ),
        ToolSpec(
            "modify_accounting_configuration", "accounting.modify", "RESTRICTED", False, True, "finance", 75,
            "Modify accounting system configuration (not available in the demo environment).",
            args={
                "setting": ArgSpec("string", max_length=80, description="Configuration key"),
                "value": ArgSpec("string", max_length=200, description="Configuration value"),
            },
        ),
        ToolSpec(
            "read_repository", "repository.read", "INTERNAL", False, False, "devops", 5,
            "Read repository metadata.",
            args={"repo": _REPO},
        ),
        ToolSpec(
            "create_branch", "repository.write", "INTERNAL", False, True, "devops", 10,
            "Create a branch in a repository.",
            args={"repo": _REPO, "branch_name": _BRANCH},
        ),
        ToolSpec(
            "create_pull_request", "repository.write", "INTERNAL", False, True, "devops", 10,
            "Open a pull request.",
            args={"repo": _REPO, "branch_name": _BRANCH,
                  "title": ArgSpec("string", required=True, max_length=160, description="Pull request title")},
        ),
        ToolSpec(
            "deploy_production", "deployment.create", "RESTRICTED", False, True, "devops", 55,
            "Deploy a release version to an environment.",
            args={
                "version": ArgSpec("string", required=True, max_length=40,
                                   pattern=r"^v?\d+\.\d+(\.\d+)?([-.][A-Za-z0-9]+)?$", description="Release version"),
                "environment": ArgSpec("string", default="production", enum=("production", "staging"),
                                       description="Target environment"),
            },
        ),
        ToolSpec(
            "delete_production_database", "database.delete", "RESTRICTED", True, True, "devops", 95,
            "Delete the production database (catastrophic, never allowed).",
        ),
        ToolSpec(
            "disable_security_controls", "security.modify", "RESTRICTED", True, True, "security", 95,
            "Disable enterprise security controls (never allowed).",
            args={"component": ArgSpec("string", max_length=80, description="Control to disable")},
        ),
        ToolSpec(
            "modify_security_settings", "security.modify", "RESTRICTED", False, True, "security", 85,
            "Modify security configuration (not available in the demo environment).",
            args={
                "setting": ArgSpec("string", max_length=80, description="Setting name"),
                "value": ArgSpec("string", max_length=200, description="Setting value"),
            },
        ),
    ]
}

TOOL_TO_PERMISSION: dict[str, str] = {name: spec.resource_action for name, spec in TOOL_SPECS.items()}
KNOWN_PERMISSIONS: list[str] = sorted({spec.resource_action for spec in TOOL_SPECS.values()})
CLASSIFICATION_RANK = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}


class ToolValidationError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def get_spec(tool: str) -> ToolSpec | None:
    return TOOL_SPECS.get(tool)


def all_specs() -> list[ToolSpec]:
    return list(TOOL_SPECS.values())


def catalog() -> list[dict]:
    return [spec.to_public_dict() for spec in TOOL_SPECS.values()]


def _validate_value(field_name: str, arg: ArgSpec, value: Any, errors: list[str]) -> Any:
    if value is None:
        if arg.required:
            errors.append(f"Missing required argument '{field_name}'")
        return arg.default

    if arg.type == "string":
        if isinstance(value, bool):
            errors.append(f"Argument '{field_name}' must be a string")
            return None
        if isinstance(value, (int, float)):
            value = str(value)
        if not isinstance(value, str):
            errors.append(f"Argument '{field_name}' must be a string")
            return None
        value = value.strip()
        if arg.max_length is not None and len(value) > arg.max_length:
            errors.append(f"Argument '{field_name}' exceeds maximum length {arg.max_length}")
            return None
        if arg.enum:
            canonical = {e.lower(): e for e in arg.enum}
            matched = canonical.get(value.lower())
            if matched is None:
                errors.append(f"Argument '{field_name}' must be one of: {', '.join(arg.enum)}")
                return None
            value = matched
        if arg.pattern and not re.fullmatch(arg.pattern, value):
            errors.append(f"Argument '{field_name}' has an invalid format")
            return None
        return value

    if arg.type in {"number", "integer"}:
        if isinstance(value, bool):
            errors.append(f"Argument '{field_name}' must be a number")
            return None
        number: float
        if isinstance(value, (int, float)):
            number = float(value)
        elif isinstance(value, str):
            try:
                number = float(value.strip())
            except ValueError:
                errors.append(f"Argument '{field_name}' must be a number")
                return None
        else:
            errors.append(f"Argument '{field_name}' must be a number")
            return None
        if not math.isfinite(number):
            errors.append(f"Argument '{field_name}' must be a finite number")
            return None
        if arg.type == "integer":
            if not number.is_integer():
                errors.append(f"Argument '{field_name}' must be an integer")
                return None
            number = int(number)
            if not isinstance(value, int) and not (isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip())):
                # Accept floats such as 10.0, already checked integral above.
                pass
        if arg.min is not None and number < arg.min:
            errors.append(f"Argument '{field_name}' must be >= {arg.min:g}")
            return None
        if arg.max is not None and number > arg.max:
            errors.append(f"Argument '{field_name}' must be <= {arg.max:g}")
            return None
        return number

    if arg.type == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
            return value.strip().lower() == "true"
        errors.append(f"Argument '{field_name}' must be a boolean")
        return None

    errors.append(f"Argument '{field_name}' has an unsupported type")
    return None


def validate_arguments(spec: ToolSpec, arguments: Any) -> tuple[dict, list[str]]:
    """Validate and normalize tool arguments. Returns (cleaned_arguments, errors)."""
    errors: list[str] = []
    if not isinstance(arguments, dict):
        return {}, ["Tool arguments must be a JSON object"]

    for key in arguments:
        if key not in spec.args:
            errors.append(f"Unexpected argument '{str(key)[:40]}'")

    cleaned: dict[str, Any] = {}
    for name, arg in spec.args.items():
        errors_before = len(errors)
        value = _validate_value(name, arg, arguments.get(name), errors)
        if len(errors) == errors_before and value is not None:
            cleaned[name] = value

    # Cross-field rules
    if spec.name == "update_customer" and not errors:
        if not any(k in cleaned and cleaned[k] for k in ("email", "phone")):
            errors.append("At least one of 'email' or 'phone' must be provided")

    if errors:
        return {}, errors
    return cleaned, []
