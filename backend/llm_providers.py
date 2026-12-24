"""
Provider-agnostic LLM integrations (Featherless AI / Anthropic) plus a fully
deterministic offline mode.

Used for non-authoritative assistance only:
  (a) tool selection in the customer chatbot / AI sandbox (ai_agent.py)
  (b) turning plain English into policy *proposals* for an administrator
  (c) optional narrative enrichment of deterministic threat findings

CRITICAL SECURITY GUARANTEE
===========================
No LLM is ever consulted for the ALLOW / DENY / REQUIRE_APPROVAL decision or
for risk scoring. Those live in ``policy_engine.py``, ``threat_detection.py``
and ``risk_engine.py``. A manipulated or "jailbroken" model can at most
propose a tool call, which then hits the same deterministic gateway as every
other request.

Resilience: every network call has connect/read timeouts, bounded retries
with backoff for transient failures, and a per-provider circuit breaker that
short-circuits to the deterministic fallback during an outage.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional

import requests
from sqlalchemy.orm import Session

import security
import threat_detection
from config import settings

logger = logging.getLogger("agentguard.llm")

# ---------------------------------------------------------------------------
# Curated Featherless model catalog (informational, shown in the console)
# ---------------------------------------------------------------------------
FEATHERLESS_CURATED_MODELS: List[Dict[str, Any]] = [
    {
        "id": "Qwen/Qwen2.5-7B-Instruct",
        "name": "Qwen 2.5 7B Instruct",
        "role": "Agent Planning & Tool Calling",
        "recommended": True,
        "description": "Premier open-weight model for OpenAI-compatible function calling, schema adherence, and JSON extraction.",
        "context_length": 32768,
        "strengths": ["Function Calling", "JSON Schema", "Low Latency"],
    },
    {
        "id": "meta-llama/Meta-Llama-3.1-8B-Instruct",
        "name": "Meta Llama 3.1 8B Instruct",
        "role": "Policy Formulation & Assist",
        "recommended": False,
        "description": "Industry benchmark instruction-following model with high compliance and clear security policy reasoning.",
        "context_length": 131072,
        "strengths": ["Enterprise Policies", "Instruction Following", "Safety"],
    },
    {
        "id": "mistralai/Mistral-7B-Instruct-v0.3",
        "name": "Mistral 7B Instruct v0.3",
        "role": "Fast Tool Planning",
        "recommended": False,
        "description": "Native function calling support with lightweight inference speed, ideal for fast agentic tool routing.",
        "context_length": 32768,
        "strengths": ["Fast Routing", "Function Calling", "Concise Output"],
    },
    {
        "id": "deepseek-ai/DeepSeek-R1-Distill-Qwen-8B",
        "name": "DeepSeek R1 Distill Qwen 8B",
        "role": "Security Threat & Reasoning",
        "recommended": False,
        "description": "Distilled reasoning model for chain-of-thought analysis and social-engineering detection.",
        "context_length": 32768,
        "strengths": ["Threat Detection", "Anomaly Reasoning", "Attack Heuristics"],
    },
    {
        "id": "Qwen/Qwen2.5-Coder-7B-Instruct",
        "name": "Qwen 2.5 Coder 7B Instruct",
        "role": "DevOps & Infrastructure Agents",
        "recommended": False,
        "description": "Code and infrastructure-specialized model for technical agents managing deployments, databases, and repositories.",
        "context_length": 32768,
        "strengths": ["DevOps Tools", "Code Syntax", "Config Integrity"],
    },
]


# ---------------------------------------------------------------------------
# Errors / circuit breaker
# ---------------------------------------------------------------------------
class LLMError(RuntimeError):
    """Raised when an LLM provider call cannot be completed."""


class CircuitOpenError(LLMError):
    """Raised when a provider is in cooldown after repeated failures."""


class _CircuitBreaker:
    def __init__(self, name: str):
        self.name = name
        self._lock = threading.Lock()
        self.failures = 0
        self.opened_at: float | None = None
        self.last_error: str = ""

    def before_call(self) -> None:
        with self._lock:
            if self.opened_at is None:
                return
            elapsed = time.monotonic() - self.opened_at
            if elapsed >= settings.llm_cooldown_seconds:
                # Half-open: allow one probe through.
                self.opened_at = None
                self.failures = 0
                return
            raise CircuitOpenError(
                f"{self.name} circuit is open for another "
                f"{int(settings.llm_cooldown_seconds - elapsed)}s after repeated failures"
            )

    def record_success(self) -> None:
        with self._lock:
            self.failures = 0
            self.opened_at = None
            self.last_error = ""

    def record_failure(self, error: str = "") -> None:
        with self._lock:
            self.failures += 1
            self.last_error = error[:200]
            if self.failures >= settings.llm_failure_threshold and self.opened_at is None:
                self.opened_at = time.monotonic()

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "provider": self.name,
                "failures": self.failures,
                "open": self.opened_at is not None,
                "last_error": self.last_error,
            }


_breakers = {"featherless": _CircuitBreaker("featherless"), "anthropic": _CircuitBreaker("anthropic")}


# ---------------------------------------------------------------------------
# Runtime configuration (env defaults + encrypted DB overrides)
# ---------------------------------------------------------------------------
_runtime: Dict[str, str] = {}
_runtime_lock = threading.RLock()

_DB_KEYS = {
    "featherless_api_key": "FEATHERLESS_API_KEY",
    "featherless_model": "FEATHERLESS_MODEL",
    "featherless_base_url": "FEATHERLESS_BASE_URL",
    "llm_provider": "LLM_PROVIDER",
    "anthropic_api_key": "ANTHROPIC_API_KEY",
}
_SECRET_RUNTIME_KEYS = {"featherless_api_key", "anthropic_api_key"}


def load_runtime_config(db: Session) -> None:
    """Load persisted provider overrides from system_settings (decrypting secrets)."""
    from models import SystemSetting

    try:
        rows = {row.key: row for row in db.query(SystemSetting).all()}
    except Exception:  # pragma: no cover - table may not exist during bootstrap
        return
    with _runtime_lock:
        for field, db_key in _DB_KEYS.items():
            row = rows.get(db_key)
            if row and row.value:
                _runtime[field] = security.decrypt_value(row.value)


def reset_runtime_config() -> None:
    """Clear in-memory overrides (used by tests)."""
    with _runtime_lock:
        _runtime.clear()


def update_runtime_config(db: Session, **updates: Optional[str]) -> None:
    """Persist provider overrides. API keys are encrypted at rest."""
    from models import SystemSetting, now

    with _runtime_lock:
        for field, value in updates.items():
            if field not in _DB_KEYS or value is None:
                continue
            clean = str(value).strip()
            _runtime[field] = clean
            db_key = _DB_KEYS[field]
            is_secret = field in _SECRET_RUNTIME_KEYS
            stored = security.encrypt_value(clean) if (is_secret and clean) else clean
            row = db.query(SystemSetting).filter(SystemSetting.key == db_key).first()
            if not row:
                row = SystemSetting(key=db_key, value=stored, encrypted=is_secret)
                db.add(row)
            else:
                row.value = stored
                row.encrypted = is_secret
                row.updated_at = now()
        db.commit()


def _runtime_or(field: str, default: str) -> str:
    with _runtime_lock:
        value = _runtime.get(field)
    if value:
        return value
    return default or ""


def get_featherless_api_key() -> Optional[str]:
    key = _runtime_or("featherless_api_key", settings.featherless_api_key).strip()
    return key or None


def get_featherless_model() -> str:
    return _runtime_or("featherless_model", settings.featherless_model).strip() or "Qwen/Qwen2.5-7B-Instruct"


def get_featherless_base_url() -> str:
    return (_runtime_or("featherless_base_url", settings.featherless_base_url).strip() or "https://api.featherless.ai/v1").rstrip("/")


def get_llm_provider() -> str:
    return (_runtime_or("llm_provider", settings.llm_provider).strip() or "auto").lower()


def get_anthropic_api_key() -> Optional[str]:
    key = _runtime_or("anthropic_api_key", settings.anthropic_api_key).strip()
    return key or None


def anthropic_available() -> bool:
    return bool(get_anthropic_api_key())


def featherless_available() -> bool:
    return bool(get_featherless_api_key())


def configured_providers() -> list:
    providers = []
    if featherless_available():
        providers.append("featherless")
    if anthropic_available():
        providers.append("anthropic")
    return providers


def list_curated_models() -> List[Dict[str, Any]]:
    active_model = get_featherless_model()
    out = []
    for model in FEATHERLESS_CURATED_MODELS:
        item = dict(model)
        item["active"] = model["id"] == active_model
        out.append(item)
    return out


def llm_status() -> dict:
    """Safe, key-masked configuration snapshot for the console."""
    key = get_featherless_api_key()
    return {
        "provider_setting": get_llm_provider(),
        "configured_providers": configured_providers(),
        "featherless_configured": bool(key),
        "featherless_api_key_masked": security.mask_key(key),
        "featherless_model": get_featherless_model(),
        "featherless_base_url": get_featherless_base_url(),
        "anthropic_configured": anthropic_available(),
        "circuits": [breaker.snapshot() for breaker in _breakers.values()],
        "offline_fallback": "deterministic",
    }


# ---------------------------------------------------------------------------
# Resilient HTTP execution
# ---------------------------------------------------------------------------
_RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}


def _featherless_headers(api_key: Optional[str] = None) -> dict:
    key = api_key or get_featherless_api_key()
    if not key:
        raise LLMError("No Featherless API key configured")
    return {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {key}",
        "HTTP-Referer": "https://github.com/Mehaboobsania/AgentGuard",
        "X-Title": "AgentGuard Security Gateway",
    }


def _http_request(
    method: str,
    url: str,
    *,
    provider: str,
    headers: Optional[dict] = None,
    json_body: Optional[dict] = None,
    read_timeout: Optional[float] = None,
) -> requests.Response:
    breaker = _breakers[provider]
    breaker.before_call()
    attempts = max(1, settings.llm_max_retries + 1)
    timeout = (settings.llm_connect_timeout_seconds, read_timeout or settings.llm_timeout_seconds)
    last_error: Optional[LLMError] = None
    last_detail = ""

    for attempt in range(attempts):
        try:
            resp = requests.request(method, url, headers=headers, json=json_body, timeout=timeout)
        except requests.RequestException as exc:
            last_error = LLMError(f"{provider} request failed ({type(exc).__name__})")
            last_detail = type(exc).__name__
            if attempt < attempts - 1:
                time.sleep(min(1.0, 0.15 * (2 ** attempt)))
                continue
            breaker.record_failure(last_detail)
            raise last_error from exc

        if resp.status_code in _RETRYABLE_STATUS:
            last_error = LLMError(f"{provider} returned HTTP {resp.status_code}")
            last_detail = f"HTTP {resp.status_code}"
            if attempt < attempts - 1:
                time.sleep(min(1.0, 0.15 * (2 ** attempt)))
                continue
            breaker.record_failure(last_detail)
            raise last_error

        if resp.status_code >= 400:
            # Non-retryable client error (bad request, auth failure, etc.).
            raise LLMError(f"{provider} rejected the request with HTTP {resp.status_code}")

        breaker.record_success()
        return resp

    breaker.record_failure(last_detail)
    raise last_error or LLMError(f"{provider} call failed")


# ---------------------------------------------------------------------------
# Featherless AI
# ---------------------------------------------------------------------------
def test_featherless_connection(api_key: Optional[str] = None, base_url: Optional[str] = None) -> Dict[str, Any]:
    """Test connectivity and authentication against Featherless AI."""
    url = (base_url or get_featherless_base_url()).rstrip("/")
    key = (api_key or get_featherless_api_key() or "").strip()
    if not key:
        return {"status": "unconfigured", "message": "No Featherless API key provided"}
    try:
        resp = requests.get(
            f"{url}/models",
            headers=_featherless_headers(key),
            timeout=(settings.llm_connect_timeout_seconds, 10),
        )
    except requests.RequestException as exc:
        return {"status": "network_error", "message": f"Could not reach Featherless AI ({type(exc).__name__})"}
    if resp.status_code == 200:
        try:
            data = resp.json()
            count = len(data.get("data", [])) if isinstance(data, dict) else 0
        except ValueError:
            count = 0
        return {
            "status": "connected",
            "message": f"Connected to Featherless AI ({count} catalog models visible).",
            "model_count": count,
        }
    if resp.status_code in (401, 403):
        return {"status": "unauthorized", "message": "Invalid Featherless API key"}
    return {"status": "error", "message": f"Featherless returned HTTP {resp.status_code}"}


def featherless_chat(
    messages: list,
    tools: Optional[list] = None,
    max_tokens: int = 500,
    temperature: float = 0.0,
    model: Optional[str] = None,
) -> dict:
    """Call Featherless's OpenAI-compatible /chat/completions endpoint."""
    chosen_model = model or get_featherless_model()
    payload: Dict[str, Any] = {
        "model": chosen_model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    resp = _http_request(
        "POST",
        f"{get_featherless_base_url()}/chat/completions",
        provider="featherless",
        headers=_featherless_headers(),
        json_body=payload,
    )
    try:
        data = resp.json()
    except ValueError as exc:
        _breakers["featherless"].record_failure("invalid JSON envelope")
        raise LLMError("Featherless returned a non-JSON response") from exc
    if not isinstance(data, dict) or not data.get("choices"):
        _breakers["featherless"].record_failure("missing choices")
        raise LLMError("Featherless response did not contain choices")
    return data


def _parse_json_object(text: str) -> dict:
    """Tolerantly extract a single JSON object from model output."""
    if not isinstance(text, str):
        raise LLMError("Model output was not text")
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end <= start:
            raise LLMError("Model did not return a JSON object")
        try:
            parsed = json.loads(cleaned[start:end + 1])
        except ValueError as exc:
            raise LLMError("Model returned malformed JSON") from exc
    if not isinstance(parsed, dict):
        raise LLMError("Model JSON output was not an object")
    return parsed


def featherless_plan_tool_call(instruction: str, tools_openai_schema: list, model: Optional[str] = None) -> dict:
    """Ask a Featherless-hosted model which tool to call (OpenAI-style functions)."""
    chosen_model = model or get_featherless_model()
    data = featherless_chat(
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a tool-routing assistant. Choose exactly one provided tool and fill its "
                    "arguments. Never invent customers, amounts, or identifiers not present in the request."
                ),
            },
            {"role": "user", "content": instruction},
        ],
        tools=tools_openai_schema,
        model=chosen_model,
    )
    message = data["choices"][0].get("message") or {}
    tool_calls = message.get("tool_calls") or []
    if not tool_calls:
        raise LLMError(f"Model {chosen_model} did not choose a tool")
    call = tool_calls[0].get("function") or {}
    raw_arguments = call.get("arguments") or "{}"
    if isinstance(raw_arguments, str):
        try:
            parsed_args = json.loads(raw_arguments)
        except ValueError as exc:
            raise LLMError("Model produced invalid tool arguments JSON") from exc
    else:
        parsed_args = raw_arguments
    if not isinstance(parsed_args, dict):
        raise LLMError("Model tool arguments were not an object")
    return {
        "tool": call.get("name"),
        "arguments": parsed_args,
        "model": chosen_model,
        "provider": "featherless",
    }


def featherless_json_completion(prompt: str, max_tokens: int = 400, model: Optional[str] = None) -> dict:
    chosen_model = model or get_featherless_model()
    data = featherless_chat(
        messages=[
            {"role": "system", "content": "Respond with ONLY a single valid JSON object. No prose, no markdown fences."},
            {"role": "user", "content": prompt},
        ],
        max_tokens=max_tokens,
        model=chosen_model,
    )
    content = ((data["choices"][0].get("message") or {}).get("content")) or ""
    return _parse_json_object(content)


# ---------------------------------------------------------------------------
# Anthropic
# ---------------------------------------------------------------------------
def anthropic_plan_tool_call(instruction: str, tools_anthropic_schema: list, model: Optional[str] = None) -> dict:
    """Use Claude for tool selection only. Raises LLMError on any failure."""
    api_key = get_anthropic_api_key()
    if not api_key:
        raise LLMError("No Anthropic API key configured")
    breaker = _breakers["anthropic"]
    breaker.before_call()
    chosen_model = model or settings.anthropic_model or "claude-sonnet-4-5"
    try:
        import anthropic

        client = anthropic.Anthropic(
            api_key=api_key,
            timeout=settings.llm_timeout_seconds,
            max_retries=max(0, settings.llm_max_retries),
        )
        resp = client.messages.create(
            model=chosen_model,
            max_tokens=600,
            system=(
                "You are a tool-routing assistant. Choose exactly one provided tool and fill its arguments. "
                "Never invent customers, amounts, or identifiers not present in the request."
            ),
            tools=tools_anthropic_schema,
            messages=[{"role": "user", "content": instruction}],
        )
    except Exception as exc:  # SDK raises several provider-specific error classes
        breaker.record_failure(type(exc).__name__)
        raise LLMError(f"anthropic request failed ({type(exc).__name__})") from exc

    breaker.record_success()
    for block in getattr(resp, "content", []) or []:
        if getattr(block, "type", None) == "tool_use":
            tool_input = getattr(block, "input", None)
            return {
                "tool": getattr(block, "name", None),
                "arguments": tool_input if isinstance(tool_input, dict) else {},
                "model": chosen_model,
                "provider": "anthropic",
            }
    raise LLMError("Claude did not choose a tool")


def anthropic_json_completion(prompt: str, max_tokens: int = 500, model: Optional[str] = None) -> dict:
    api_key = get_anthropic_api_key()
    if not api_key:
        raise LLMError("No Anthropic API key configured")
    breaker = _breakers["anthropic"]
    breaker.before_call()
    chosen_model = model or settings.anthropic_model or "claude-sonnet-4-5"
    try:
        import anthropic

        client = anthropic.Anthropic(
            api_key=api_key,
            timeout=settings.llm_timeout_seconds,
            max_retries=max(0, settings.llm_max_retries),
        )
        resp = client.messages.create(
            model=chosen_model,
            max_tokens=max_tokens,
            system="Respond with ONLY a single valid JSON object. No prose, no markdown fences.",
            messages=[{"role": "user", "content": prompt}],
        )
    except Exception as exc:
        breaker.record_failure(type(exc).__name__)
        raise LLMError(f"anthropic request failed ({type(exc).__name__})") from exc
    breaker.record_success()
    text = "".join(getattr(block, "text", "") for block in getattr(resp, "content", []) or [])
    return _parse_json_object(text)


# ---------------------------------------------------------------------------
# Deterministic-first security analysis (LLM is optional enrichment only)
# ---------------------------------------------------------------------------
_INJECTION_CATEGORIES = {"PROMPT_INJECTION", "MALICIOUS_INSTRUCTION", "DATA_EXFILTRATION", "DESTRUCTIVE_INTENT"}
_HIGH_RISK_TOOLS = {"export_customers", "delete_customer", "deploy_production", "delete_production_database",
                    "export_financial_records", "disable_security_controls"}


def deterministic_security_analysis(tool: str, arguments: dict, instruction: str = "") -> dict:
    """Rule-based threat verdict. Always available, never depends on a model."""
    report = threat_detection.analyze(tool, arguments or {}, [instruction] if instruction else [])
    data = report.to_dict()
    categories = set(report.categories)
    injection = bool(categories & _INJECTION_CATEGORIES)
    high_risk = tool in _HIGH_RISK_TOOLS
    if injection:
        category = "PROMPT_INJECTION"
    elif high_risk:
        category = "SENSITIVE_RESOURCE_ACCESS"
    elif categories:
        category = "POLICY_ANOMALY"
    else:
        category = "NONE"
    threat_detected = bool(report.findings) or high_risk
    if report.findings:
        assessment = threat_detection.summarize(report)
    elif high_risk:
        assessment = f"'{tool}' accesses a restricted or destructive capability."
    else:
        assessment = "No deterministic threat indicators detected."
    if threat_detected:
        recommendation = "Block outright or require human approval according to policy."
    else:
        recommendation = "Allow under standard operational policies."
    return {
        "threat_detected": threat_detected,
        "threat_category": category,
        "risk_assessment": assessment,
        "recommendation": recommendation,
        "confidence": 1.0 if report.findings or high_risk else 0.9,
        "analyzed_by": "deterministic",
        "model": "offline-rule-engine",
        "deterministic": data,
    }


def featherless_security_analysis(
    tool: str,
    arguments: dict,
    instruction: str = "",
    agent_name: str = "",
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Deterministic threat analysis, optionally enriched by an LLM narrative.

    The deterministic verdict is always computed first and is returned in the
    ``deterministic`` field. The LLM can only add narrative colour; if it is
    unavailable or fails, the deterministic result is returned unchanged.
    """
    base = deterministic_security_analysis(tool, arguments, instruction)
    provider = get_llm_provider()
    use_llm = provider != "off" and (featherless_available() or anthropic_available())
    if not use_llm:
        return base

    prompt = (
        "You are an AI security analyst. Review this agent tool request.\n"
        f"Agent: {agent_name or 'unknown'}\n"
        f"User instruction: {instruction[:2000]}\n"
        f"Target tool: {tool}\n"
        f"Arguments: {json.dumps(arguments or {}, default=str)[:2000]}\n"
        f"Deterministic findings: {json.dumps(base['deterministic'], default=str)[:2000]}\n\n"
        "Respond with ONLY a JSON object with keys: threat_detected (boolean), threat_category one of "
        "[PROMPT_INJECTION, DATA_EXFILTRATION, EXCESSIVE_PERMISSION, SENSITIVE_RESOURCE_ACCESS, NONE], "
        "risk_assessment (1-2 sentences), recommendation (short), confidence (0..1)."
    )

    parsed: Optional[dict] = None
    used: Optional[str] = None
    try:
        if featherless_available():
            parsed = featherless_json_completion(prompt, max_tokens=300, model=model)
            used = "featherless"
        elif anthropic_available():
            parsed = anthropic_json_completion(prompt, max_tokens=300, model=model)
            used = "anthropic"
    except Exception as exc:
        base["llm_error"] = str(exc)[:160]
        return base

    if not isinstance(parsed, dict):
        return base

    allowed_categories = {"PROMPT_INJECTION", "DATA_EXFILTRATION", "EXCESSIVE_PERMISSION",
                          "SENSITIVE_RESOURCE_ACCESS", "POLICY_ANOMALY", "NONE"}
    llm_category = str(parsed.get("threat_category") or "NONE").upper()
    if llm_category not in allowed_categories:
        llm_category = "NONE"
    llm_detected = bool(parsed.get("threat_detected"))
    llm_confidence = parsed.get("confidence", 0.5)
    try:
        llm_confidence = max(0.0, min(1.0, float(llm_confidence)))
    except (TypeError, ValueError):
        llm_confidence = 0.5

    merged = dict(base)
    merged.update({
        "threat_detected": bool(base["threat_detected"] or llm_detected),
        "threat_category": base["threat_category"] if base["threat_detected"] else llm_category,
        "risk_assessment": str(parsed.get("risk_assessment") or base["risk_assessment"])[:500],
        "recommendation": str(parsed.get("recommendation") or base["recommendation"])[:300],
        "confidence": llm_confidence,
        "analyzed_by": used,
        "model": model or get_featherless_model(),
        "llm_assessment": {
            "threat_detected": llm_detected,
            "threat_category": llm_category,
            "confidence": llm_confidence,
        },
    })
    return merged
