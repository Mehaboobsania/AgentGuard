"""Structured logging with request correlation and secret redaction."""
from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from datetime import datetime, timezone

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")

_SECRET_PATTERNS = [
    re.compile(r"(ag_[A-Za-z0-9_\-]{12,})"),
    re.compile(r"(sk-[A-Za-z0-9_\-]{12,})"),
    re.compile(r"(fl_[A-Za-z0-9_\-]{8,})"),
    re.compile(r"(?i)(bearer\s+)([A-Za-z0-9_\-\.]{8,})"),
    re.compile(r"(?i)((?:api[_-]?key|authorization|password|secret|token)[\"']?\s*[:=]\s*[\"']?)([^\s,;\"']{6,})"),
]


def redact(text: str) -> str:
    """Mask anything that looks like an API key, bearer token, or credential."""
    if not text:
        return text
    out = text
    for idx, pattern in enumerate(_SECRET_PATTERNS):
        if pattern.groups == 2:
            out = pattern.sub(lambda m: m.group(1) + "***" + (m.group(2)[-4:] if len(m.group(2)) > 4 and idx < 4 else ""), out)
        else:
            out = pattern.sub("***", out)
    return out


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_var.get(),
            "message": redact(record.getMessage()),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            for key, value in extra_fields.items():
                payload[key] = redact(str(value)) if isinstance(value, str) else value
        if record.exc_info:
            payload["exception"] = redact(self.formatException(record.exc_info))
        try:
            return json.dumps(payload, default=str)
        except Exception:
            return json.dumps({"ts": payload["ts"], "level": payload["level"], "message": "log serialization error"})


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    # Keep noisy library loggers at bay; access logs stay at WARNING to avoid URL/key leakage.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)


def log_event(logger: logging.Logger, level: int, message: str, **fields) -> None:
    record = logger.makeRecord(logger.name, level, "(agentguard)", 0, message, (), None)
    record.extra_fields = fields
    logger.handle(record)
