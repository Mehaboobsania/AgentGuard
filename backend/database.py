"""
Database setup for AgentGuard.

Defaults to a local SQLite file so the project runs with zero external
services. Set DATABASE_URL (e.g. a PostgreSQL URL) to use another database.
SQLite connections enable WAL journaling, foreign keys, and a busy timeout so
concurrent gateway requests and approval decisions behave predictably.
"""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

from config import settings

logger = logging.getLogger("agentguard.database")


def _ensure_sqlite_parent(url: str) -> None:
    prefix = "sqlite:///"
    if url.startswith(prefix):
        path = url[len(prefix):]
        if path and path != ":memory:":
            try:
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass


_ensure_sqlite_parent(settings.database_url)

_connect_args = {"check_same_thread": False, "timeout": 30} if settings.is_sqlite() else {}
engine = create_engine(
    settings.database_url,
    connect_args=_connect_args,
    pool_pre_ping=True,
    future=True,
)


if settings.is_sqlite():

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record):  # pragma: no cover - driver hook
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=10000")
            try:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
            except Exception:
                pass
        finally:
            cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Columns added after the original hackathon schema. Applied idempotently so an
# existing agentguard.db from the hackathon version upgrades in place.
_ADDITIVE_COLUMNS = {
    "users": [
        ("api_key_hash", "VARCHAR"),
        ("key_prefix", "VARCHAR DEFAULT ''"),
        ("is_active", "BOOLEAN DEFAULT 1"),
        ("last_login_at", "DATETIME"),
    ],
    "agents": [
        ("kill_switch", "BOOLEAN DEFAULT 0"),
        ("updated_at", "DATETIME"),
        ("last_seen_at", "DATETIME"),
    ],
    "agent_credentials": [
        ("label", "VARCHAR DEFAULT ''"),
        ("last_used_at", "DATETIME"),
        ("expires_at", "DATETIME"),
        ("revoked_at", "DATETIME"),
    ],
    "policies": [
        ("condition_value_text", "VARCHAR"),
        ("created_by", "VARCHAR DEFAULT ''"),
        ("updated_at", "DATETIME"),
    ],
    "action_requests": [
        ("reason", "TEXT DEFAULT ''"),
        ("risk_score", "INTEGER DEFAULT 0"),
        ("risk_level", "VARCHAR DEFAULT ''"),
        ("threat_score", "INTEGER DEFAULT 0"),
        ("threat_level", "VARCHAR DEFAULT ''"),
        ("explainability_json", "TEXT DEFAULT '{}'"),
        ("executed_at", "DATETIME"),
        ("duration_ms", "INTEGER DEFAULT 0"),
        ("source", "VARCHAR DEFAULT 'gateway'"),
        ("error", "TEXT DEFAULT ''"),
    ],
    "risk_assessments": [
        ("threat_score", "INTEGER DEFAULT 0"),
        ("threat_level", "VARCHAR DEFAULT ''"),
    ],
    "approval_requests": [
        ("expires_at", "DATETIME"),
        ("consumed_at", "DATETIME"),
        ("decision_note", "TEXT"),
    ],
    "audit_events": [
        ("threat_score", "INTEGER DEFAULT 0"),
    ],
    "tools": [
        ("risk_base", "INTEGER DEFAULT 20"),
        ("mutating", "BOOLEAN DEFAULT 0"),
        ("category", "VARCHAR DEFAULT 'general'"),
    ],
    "system_settings": [
        ("updated_at", "DATETIME"),
        ("encrypted", "BOOLEAN DEFAULT 0"),
    ],
}

_INDEXES = [
    ("ux_audit_events_previous_hash", "CREATE UNIQUE INDEX IF NOT EXISTS ux_audit_events_previous_hash ON audit_events (previous_event_hash)"),
    ("ix_action_requests_status", "CREATE INDEX IF NOT EXISTS ix_action_requests_status ON action_requests (status)"),
    ("ix_action_requests_created_at", "CREATE INDEX IF NOT EXISTS ix_action_requests_created_at ON action_requests (created_at)"),
    ("ix_approval_requests_status", "CREATE INDEX IF NOT EXISTS ix_approval_requests_status ON approval_requests (status)"),
    ("ix_audit_events_request_id", "CREATE INDEX IF NOT EXISTS ix_audit_events_request_id ON audit_events (request_id)"),
    ("ix_audit_events_event_type", "CREATE INDEX IF NOT EXISTS ix_audit_events_event_type ON audit_events (event_type)"),
    ("ix_users_api_key_hash", "CREATE INDEX IF NOT EXISTS ix_users_api_key_hash ON users (api_key_hash)"),
    ("ix_security_alerts_status", "CREATE INDEX IF NOT EXISTS ix_security_alerts_status ON security_alerts (status)"),
]


def run_migrations(bind=None) -> list[str]:
    """Apply lightweight, idempotent schema upgrades. Returns applied versions."""
    bind = bind or engine
    applied: list[str] = []
    with bind.begin() as conn:
        conn.execute(text(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version VARCHAR PRIMARY KEY, applied_at VARCHAR NOT NULL)"
        ))
        existing_versions = {row[0] for row in conn.execute(text("SELECT version FROM schema_migrations"))}

        # 0001: additive columns for enhanced models (safe on fresh databases too).
        if "0001_enhanced_columns" not in existing_versions:
            inspector = inspect(conn)
            table_names = set(inspector.get_table_names())
            for table, columns in _ADDITIVE_COLUMNS.items():
                if table not in table_names:
                    continue
                present = {c["name"] for c in inspector.get_columns(table)}
                for name, ddl in columns:
                    if name not in present:
                        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
            conn.execute(text(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (:v, datetime('now'))"
            ), {"v": "0001_enhanced_columns"})
            applied.append("0001_enhanced_columns")

        # 0002: indexes (skip unique audit index if legacy data already contains duplicates).
        if "0002_indexes" not in existing_versions:
            for name, ddl in _INDEXES:
                try:
                    conn.execute(text(ddl))
                except Exception as exc:  # pragma: no cover - depends on legacy data
                    logger.warning("Could not create index %s: %s", name, exc)
            conn.execute(text(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (:v, datetime('now'))"
            ), {"v": "0002_indexes"})
            applied.append("0002_indexes")
    return applied


def init_db() -> None:
    """Create all tables (if missing) and run versioned migrations."""
    import models  # noqa: F401  -- registers mappers on Base.metadata

    Base.metadata.create_all(bind=engine)
    run_migrations(engine)
