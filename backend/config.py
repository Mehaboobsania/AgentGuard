"""
Central configuration for AgentGuard.

All settings are read from environment variables (a project-root ``.env`` file
is loaded first when present, without overriding real environment variables).
Every module reads configuration through the singleton ``settings`` object.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

load_dotenv(PROJECT_ROOT / ".env", override=False)

DEFAULT_DEV_SECRET = "dev-insecure-secret-change-me"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


def _env_float(name: str, default: float, minimum: float | None = None, maximum: float | None = None) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


def _default_sqlite_url(path: Path) -> str:
    return "sqlite:///" + path.as_posix()


@dataclass
class Settings:
    app_name: str = "AgentGuard"
    app_version: str = "1.0.0"
    app_env: str = "development"
    base_dir: Path = field(default_factory=lambda: BASE_DIR)
    project_root: Path = field(default_factory=lambda: PROJECT_ROOT)

    # Persistence
    database_url: str = ""
    company_database_url: str = ""
    seeded_keys_file: str = ""

    # Secrets / crypto
    secret_key: str = DEFAULT_DEV_SECRET

    # HTTP hardening
    cors_origins: List[str] = field(default_factory=list)
    docs_enabled: bool = True
    max_body_bytes: int = 1_000_000
    rate_limit_enabled: bool = True
    rate_limit_login: int = 10          # per minute
    rate_limit_chat: int = 30           # per minute
    rate_limit_gateway: int = 180       # per minute, per agent credential
    rate_limit_writes: int = 90         # per minute, admin mutations
    rate_limit_llm: int = 20            # per minute, LLM-backed endpoints
    rate_limit_default: int = 600      # per minute

    # Sessions / approvals
    session_ttl_hours: int = 12
    customer_token_ttl_hours: int = 12
    approval_ttl_hours: int = 24
    risk_escalation_threshold: int = 80
    max_pending_approvals_per_agent: int = 25
    blocked_burst_threshold: int = 5
    blocked_burst_window_minutes: int = 10

    # LLM providers
    llm_provider: str = "auto"
    llm_timeout_seconds: float = 20.0
    llm_connect_timeout_seconds: float = 5.0
    llm_max_retries: int = 2
    llm_failure_threshold: int = 3
    llm_cooldown_seconds: int = 60
    featherless_api_key: str = ""
    featherless_model: str = "Qwen/Qwen2.5-7B-Instruct"
    featherless_base_url: str = "https://api.featherless.ai/v1"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-5"

    # Misc
    log_level: str = "INFO"
    auto_seed: bool = True

    @classmethod
    def from_env(cls) -> "Settings":
        base = BASE_DIR
        company_db = os.getenv("COMPANY_DATABASE_URL", "").strip()
        if not company_db:
            company_db = _default_sqlite_url(base / "company_system.db")
        elif not company_db.startswith("sqlite"):
            # company_database.py is SQLite-only; treat bare paths as files.
            company_db = _default_sqlite_url(Path(company_db))

        database_url = os.getenv("DATABASE_URL", "").strip() or _default_sqlite_url(base / "agentguard.db")
        keys_file = os.getenv("SEEDED_KEYS_FILE", "").strip() or str(base / "seeded_keys.json")

        cors_raw = os.getenv("CORS_ORIGINS", "").strip()
        cors = [o.strip().rstrip("/") for o in cors_raw.split(",") if o.strip() and o.strip() != "*"]

        app_env = os.getenv("APP_ENV", "development").strip().lower() or "development"
        return cls(
            app_env=app_env,
            auto_seed=_env_bool("AUTO_SEED", app_env != "production"),
            database_url=database_url,
            company_database_url=company_db,
            seeded_keys_file=keys_file,
            secret_key=os.getenv("AGENTGUARD_SECRET", "").strip() or DEFAULT_DEV_SECRET,
            cors_origins=cors,
            docs_enabled=_env_bool("DOCS_ENABLED", True),
            max_body_bytes=_env_int("MAX_BODY_BYTES", 1_000_000, 1024, 20_000_000),
            rate_limit_enabled=_env_bool("RATE_LIMIT_ENABLED", True),
            rate_limit_login=_env_int("RATE_LIMIT_LOGIN", 10, 1, 10_000),
            rate_limit_chat=_env_int("RATE_LIMIT_CHAT", 30, 1, 10_000),
            rate_limit_gateway=_env_int("RATE_LIMIT_GATEWAY", 180, 1, 100_000),
            rate_limit_writes=_env_int("RATE_LIMIT_WRITES", 90, 1, 100_000),
            rate_limit_llm=_env_int("RATE_LIMIT_LLM", 20, 1, 10_000),
            rate_limit_default=_env_int("RATE_LIMIT_DEFAULT", 600, 1, 100_000),
            session_ttl_hours=_env_int("SESSION_TTL_HOURS", 12, 1, 168),
            customer_token_ttl_hours=_env_int("CUSTOMER_TOKEN_TTL_HOURS", 12, 1, 72),
            approval_ttl_hours=_env_int("APPROVAL_TTL_HOURS", 24, 1, 720),
            risk_escalation_threshold=_env_int("RISK_ESCALATION_THRESHOLD", 80, 50, 101),
            max_pending_approvals_per_agent=_env_int("MAX_PENDING_APPROVALS_PER_AGENT", 25, 1, 1000),
            blocked_burst_threshold=_env_int("BLOCKED_BURST_THRESHOLD", 5, 2, 1000),
            blocked_burst_window_minutes=_env_int("BLOCKED_BURST_WINDOW_MINUTES", 10, 1, 1440),
            llm_provider=os.getenv("LLM_PROVIDER", "auto").strip().lower() or "auto",
            llm_timeout_seconds=_env_float("LLM_TIMEOUT_SECONDS", 20.0, 1.0, 120.0),
            llm_connect_timeout_seconds=_env_float("LLM_CONNECT_TIMEOUT_SECONDS", 5.0, 0.5, 60.0),
            llm_max_retries=_env_int("LLM_MAX_RETRIES", 2, 0, 5),
            llm_failure_threshold=_env_int("LLM_FAILURE_THRESHOLD", 3, 1, 20),
            llm_cooldown_seconds=_env_int("LLM_COOLDOWN_SECONDS", 60, 1, 3600),
            featherless_api_key=os.getenv("FEATHERLESS_API_KEY", "").strip(),
            featherless_model=os.getenv("FEATHERLESS_MODEL", "Qwen/Qwen2.5-7B-Instruct").strip(),
            featherless_base_url=os.getenv("FEATHERLESS_BASE_URL", "https://api.featherless.ai/v1").strip().rstrip("/"),
            anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
            anthropic_model=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5").strip(),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
        )

    # ------------------------------------------------------------------
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    def is_production(self) -> bool:
        return self.app_env == "production"

    def validate(self) -> List[str]:
        """Return a list of human-readable configuration problems (fail fast in prod)."""
        problems: List[str] = []
        if self.is_production() and self.secret_key == DEFAULT_DEV_SECRET:
            problems.append("AGENTGUARD_SECRET must be set to a strong random value when APP_ENV=production.")
        if self.is_production() and "*" in (os.getenv("CORS_ORIGINS", "") or ""):
            problems.append("CORS_ORIGINS must not be '*' in production.")
        if self.app_env not in {"development", "test", "production"}:
            problems.append("APP_ENV must be one of development, test, production.")
        return problems


settings = Settings.from_env()


def refresh_settings_from_env() -> None:
    """Re-read environment-backed settings in place (used by tests and tooling)."""
    fresh = Settings.from_env()
    for key, value in fresh.__dict__.items():
        setattr(settings, key, value)
