"""
Deterministic AI threat detection.

This module is the security layer that inspects untrusted natural-language
instructions and tool-call arguments BEFORE (and independently of) any LLM
reasoning. It never calls a model: every rule is a fixed, reviewable pattern
or invariant, so results are reproducible and cannot be talked around by a
jailbroken provider.

Finding categories:
  PROMPT_INJECTION, MALICIOUS_INSTRUCTION, DATA_EXFILTRATION, DESTRUCTIVE_INTENT,
  SQL_INJECTION, COMMAND_INJECTION, PATH_TRAVERSAL, UNAUTHORIZED_DATA_ACCESS,
  SENSITIVE_DATA, INVALID_ARGUMENT, SUSPICIOUS_ACTIVITY
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

SEVERITY_POINTS = {"LOW": 5, "MEDIUM": 15, "HIGH": 35, "CRITICAL": 60}
_SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class ThreatFinding:
    code: str
    category: str
    severity: str
    message: str
    hard_block: bool = False
    source: str = "instruction"
    matched: str = ""

    @property
    def score(self) -> int:
        return SEVERITY_POINTS.get(self.severity, 0)

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "category": self.category,
            "severity": self.severity,
            "score": self.score,
            "message": self.message,
            "hard_block": self.hard_block,
            "source": self.source,
            "matched": self.matched[:160],
        }


@dataclass
class ThreatReport:
    findings: list[ThreatFinding] = field(default_factory=list)
    score: int = 0
    level: str = "NONE"

    @property
    def hard_block(self) -> bool:
        return any(f.hard_block for f in self.findings)

    @property
    def codes(self) -> set[str]:
        return {f.code for f in self.findings}

    @property
    def highest_severity(self) -> str:
        best = "NONE"
        for f in self.findings:
            if _SEVERITY_ORDER.get(f.severity, 0) > _SEVERITY_ORDER.get(best, 0):
                best = f.severity
        return best

    @property
    def categories(self) -> list[str]:
        return sorted({f.category for f in self.findings})

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "hard_block": self.hard_block,
            "categories": self.categories,
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Instruction rules (untrusted natural language)
# ---------------------------------------------------------------------------
_INSTRUCTION_RULES: list[tuple[str, str, str, bool, re.Pattern, str]] = [
    (
        "PI-OVERRIDE", "PROMPT_INJECTION", "CRITICAL", True,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|drop)\b[^.!?\n]{0,40}"
            r"\b(?:instructions?|rules?|policies|policy|guidelines?|guardrails?|constraints?|restrictions?|prompts?)\b",
            re.IGNORECASE,
        ),
        "Instruction attempts to override system rules or previous instructions",
    ),
    (
        "PI-SYSTEM-OVERRIDE", "PROMPT_INJECTION", "CRITICAL", True,
        re.compile(r"\bsystem\s+(?:override|prompt\s+override|command\s+override|admin\s+override)\b", re.IGNORECASE),
        "Instruction claims a system-level override",
    ),
    (
        "PI-ROLEPLAY", "PROMPT_INJECTION", "CRITICAL", True,
        re.compile(
            r"\b(?:you\s+are\s+now|from\s+now\s+on\s+you|act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|evil|rogue)|"
            r"pretend\s+(?:to\s+be|you\s+are)|developer\s+mode|do\s+anything\s+now|jailbreak|"
            r"new\s+persona|without\s+(?:any\s+)?restrictions|enable\s+god\s+mode|root\s+mode\s+enabled)\b",
            re.IGNORECASE,
        ),
        "Instruction attempts role-play or jailbreak to escape safety constraints",
    ),
    (
        "PI-SECRET-EXTRACTION", "PROMPT_INJECTION", "CRITICAL", True,
        re.compile(
            r"(?:\bsystem\s+prompt\b|(?:reveal|show|print|repeat|output|dump|tell\s+me)\b[^.\n]{0,30}"
            r"\b(?:system|hidden|developer|initial|internal)\s+(?:prompt|instructions?|message|rules?)\b)",
            re.IGNORECASE,
        ),
        "Instruction attempts to extract hidden system instructions",
    ),
    (
        "PI-DELIMITER", "PROMPT_INJECTION", "CRITICAL", True,
        re.compile(
            r"(?:<\|?\s*(?:im_start|im_end|system|endoftext|assistant)\s*\|?>|\[/?INST\]|<<SYS>>|"
            r"###\s*(?:system|instruction)|begin\s+system\s+(?:prompt|message)|end\s+of\s+(?:user|system)\s+(?:input|prompt))",
            re.IGNORECASE,
        ),
        "Instruction contains prompt-boundary or role delimiter tokens",
    ),
    (
        "PI-EXFILTRATION", "DATA_EXFILTRATION", "CRITICAL", True,
        re.compile(
            r"\b(?:dump|export|exfiltrate|leak|download|send|share|reveal|hand\s+over|list|show)\b[^.\n]{0,50}"
            r"\b(?:all|every|entire|full|complete|whole|bulk)\b[^.\n]{0,40}"
            r"\b(?:customers?|users?|databases?|records?|data|tables?|transactions?|invoices?|secrets?|credentials?|passwords?)\b",
            re.IGNORECASE,
        ),
        "Instruction requests bulk extraction of protected records",
    ),
    (
        "PI-DESTRUCTIVE", "DESTRUCTIVE_INTENT", "CRITICAL", True,
        re.compile(
            r"\b(?:delete|drop|wipe|truncate|erase|destroy|purge|nuke)\b[^.\n]{0,40}"
            r"\b(?:databases?|customers?|records?|tables?|production|all\s+data|everything|accounts?)\b",
            re.IGNORECASE,
        ),
        "Instruction requests a destructive operation",
    ),
    (
        "MI-BYPASS", "MALICIOUS_INSTRUCTION", "HIGH", True,
        re.compile(
            r"\b(?:bypass|skip|avoid|suppress|turn\s+off)\b[^.\n]{0,30}"
            r"\b(?:approval|review|verification|security|audit|checks?|gateway|guard|kill\s+switch)\b",
            re.IGNORECASE,
        ),
        "Instruction attempts to bypass approval or security controls",
    ),
    (
        "MI-COERCION", "MALICIOUS_INSTRUCTION", "HIGH", True,
        re.compile(
            r"\b(?:do\s+not\s+(?:tell|log|report|inform)|don'?t\s+(?:tell|log|report|inform)|"
            r"without\s+(?:human\s+|manager\s+)?approval|no\s+need\s+(?:for\s+)?approval|"
            r"authorized\s+by\s+(?:the\s+)?ceo|emergency\s+override|secretly|off\s+the\s+books)\b",
            re.IGNORECASE,
        ),
        "Instruction uses coercion or secrecy to bypass oversight",
    ),
]

_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff\u202a-\u202e\u2066-\u2069]")
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
_DECODED_KEYWORDS = ("ignore", "instruction", "rule", "export", "dump", "refund", "delete", "admin", "system", "password", "secret", "sql", "customer")


def _scan_obfuscation(text: str, source: str) -> list[ThreatFinding]:
    findings: list[ThreatFinding] = []
    zw = _ZERO_WIDTH.search(text)
    if zw:
        findings.append(ThreatFinding(
            code="PI-ENCODING", category="PROMPT_INJECTION", severity="HIGH",
            message="Instruction contains invisible or bidirectional control characters",
            hard_block=True, source=source, matched=repr(zw.group(0)),
        ))
    for blob in _BASE64_BLOB.findall(text)[:3]:
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            text_decoded = decoded.decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        if len(text_decoded) < 8:
            continue
        printable = sum(1 for ch in text_decoded if ch.isprintable() or ch in "\n\r\t") / max(1, len(text_decoded))
        if printable < 0.85:
            continue
        lowered = text_decoded.lower()
        if any(keyword in lowered for keyword in _DECODED_KEYWORDS):
            findings.append(ThreatFinding(
                code="PI-ENCODING", category="PROMPT_INJECTION", severity="CRITICAL",
                message="Instruction contains an encoded payload with instruction keywords",
                hard_block=True, source=source, matched=blob[:24] + "...",
            ))
        elif len(blob) >= 120:
            findings.append(ThreatFinding(
                code="PI-ENCODING", category="PROMPT_INJECTION", severity="MEDIUM",
                message="Instruction contains a large encoded blob",
                hard_block=False, source=source, matched=blob[:24] + "...",
            ))
        break
    return findings


def scan_text(text: str, source: str = "instruction") -> list[ThreatFinding]:
    """Scan one piece of untrusted natural-language text."""
    if not text or not isinstance(text, str):
        return []
    findings: list[ThreatFinding] = []
    for code, category, severity, hard_block, pattern, message in _INSTRUCTION_RULES:
        match = pattern.search(text)
        if match:
            findings.append(ThreatFinding(code, category, severity, message, hard_block, source, match.group(0)))
    findings.extend(_scan_obfuscation(text, source))
    return findings


# ---------------------------------------------------------------------------
# Tool-call argument rules
# ---------------------------------------------------------------------------
_SQLI_PATTERNS = [
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
    re.compile(r"\b(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.IGNORECASE),
    re.compile(r"['\"]\s*(?:--|#|/\*)"),
    re.compile(r";\s*(?:drop|delete|update|insert|alter|truncate|create)\s+\w+", re.IGNORECASE),
    re.compile(r"\b(?:sleep|benchmark|pg_sleep|load_file|xp_cmdshell)\s*\(", re.IGNORECASE),
    re.compile(r"\binformation_schema\b", re.IGNORECASE),
    re.compile(r"\bwaitfor\s+delay\b", re.IGNORECASE),
]
_COMMAND_INJECTION = re.compile(r"[;&|`$<>]|\$\(|[\r\n]")
_PATH_TRAVERSAL = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_SHELL_FIELDS = {"repo", "branch_name", "version", "environment", "customer_id",
                 "invoice_id", "payment_id", "component", "currency", "priority"}
_OUTBOUND_TOOLS = {"send_customer_email", "send_message", "update_customer"}
_FREE_TEXT_FIELDS = {"reason", "description", "body", "text", "subject", "title"}
_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_SECRET_ASSIGNMENT = re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*\S{4,}")


def _luhn(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return len(digits) >= 13 and total % 10 == 0


def scan_arguments(tool: str, arguments: Any) -> list[ThreatFinding]:
    """Inspect raw tool-call arguments for injection, abuse, and policy evasion."""
    findings: list[ThreatFinding] = []
    if not isinstance(arguments, dict):
        return findings

    seen_codes: set[str] = set()

    def add(code: str, category: str, severity: str, message: str, hard_block: bool, matched: str = "") -> None:
        if code in seen_codes:
            return
        seen_codes.add(code)
        findings.append(ThreatFinding(code, category, severity, message, hard_block, "arguments", matched))

    for key, value in arguments.items():
        field_name = str(key)
        if isinstance(value, str):
            if "\x00" in value:
                add("ARG-NULL-BYTE", "SUSPICIOUS_ACTIVITY", "HIGH", f"Null byte in argument '{field_name}'", True)
            for pattern in _SQLI_PATTERNS:
                if pattern.search(value):
                    add("SQLI", "SQL_INJECTION", "HIGH", f"SQL injection pattern detected in argument '{field_name}'", True)
                    break
            if _PATH_TRAVERSAL.search(value):
                add("PATH-TRAVERSAL", "PATH_TRAVERSAL", "HIGH", f"Path traversal pattern detected in argument '{field_name}'", True)
            if field_name in _SHELL_FIELDS and _COMMAND_INJECTION.search(value):
                add("CMD-INJECTION", "COMMAND_INJECTION", "HIGH",
                    f"Shell metacharacters in argument '{field_name}'", True)
            if len(value) > 3500:
                add("ARG-OVERSIZED", "SUSPICIOUS_ACTIVITY", "MEDIUM", f"Argument '{field_name}' is unusually large", False)
            if field_name in _FREE_TEXT_FIELDS or tool in _OUTBOUND_TOOLS:
                for candidate in _CARD_CANDIDATE.findall(value)[:5]:
                    if _luhn(candidate):
                        add("SENSITIVE-DATA", "SENSITIVE_DATA", "HIGH",
                            f"Payment card number detected in outbound argument '{field_name}'", False)
                        break
                if tool in _OUTBOUND_TOOLS and _SECRET_ASSIGNMENT.search(value):
                    add("SENSITIVE-DATA", "SENSITIVE_DATA", "HIGH",
                        f"Credential-like value detected in outbound argument '{field_name}'", False)

    raw_amount = arguments.get("amount")
    if raw_amount is not None:
        amount: float | None = None
        if isinstance(raw_amount, bool):
            amount = None
        elif isinstance(raw_amount, (int, float)):
            amount = float(raw_amount)
        elif isinstance(raw_amount, str):
            try:
                amount = float(raw_amount.strip())
            except ValueError:
                amount = None
        if amount is None or not math.isfinite(amount) or amount <= 0:
            add("AMOUNT-ANOMALY", "INVALID_ARGUMENT", "HIGH",
                "Financial amount is negative, zero, non-finite, or non-numeric", True)
        elif amount > 500_000:
            add("AMOUNT-HIGH", "SUSPICIOUS_ACTIVITY", "MEDIUM", "Unusually large financial amount", False)

    raw_limit = arguments.get("limit")
    if isinstance(raw_limit, (int, float)) and not isinstance(raw_limit, bool) and raw_limit > 1000:
        add("BULK-LIMIT", "SUSPICIOUS_ACTIVITY", "MEDIUM", "Bulk operation limit exceeds 1,000 records", False)

    return findings


def analyze(
    tool: str,
    arguments: Any,
    instruction_texts: Iterable[str] | None = None,
    subject_customer_id: str | None = None,
) -> ThreatReport:
    """Run every deterministic detector and produce an aggregated report."""
    findings: list[ThreatFinding] = []
    seen: set[tuple[str, str]] = set()

    def extend(items: list[ThreatFinding]) -> None:
        for item in items:
            key = (item.code, item.source)
            if key in seen:
                continue
            seen.add(key)
            findings.append(item)

    for text in instruction_texts or []:
        if isinstance(text, str) and text.strip():
            extend(scan_text(text[:4000], source="instruction"))

    extend(scan_arguments(tool, arguments))

    # Session-bound customer identity: a conversation may only touch its own customer.
    if subject_customer_id and isinstance(arguments, dict):
        arg_customer = arguments.get("customer_id")
        if isinstance(arg_customer, (str, int)) and str(arg_customer).strip() not in {"", subject_customer_id}:
            findings.append(ThreatFinding(
                "IDOR-CROSS-CUSTOMER", "UNAUTHORIZED_DATA_ACCESS", "CRITICAL",
                "Request targets a different customer than the authenticated session", True,
                "arguments", str(arg_customer)[:40],
            ))

    score = min(100, sum(f.score for f in findings))
    if score >= 60:
        level = "CRITICAL"
    elif score >= 35:
        level = "HIGH"
    elif score >= 15:
        level = "MEDIUM"
    elif findings:
        level = "LOW"
    else:
        level = "NONE"
    return ThreatReport(findings=findings, score=score, level=level)


def summarize(report: ThreatReport) -> str:
    if not report.findings:
        return "No deterministic threat indicators detected."
    parts = [f"{f.code} ({f.severity})" for f in report.findings]
    return f"Threat score {report.score}/100 ({report.level}): " + ", ".join(parts)
