"""Tamper-evident audit logging (SHA-256 hash chain) and explanations."""
from __future__ import annotations

import datetime as dt
import json
import logging
import threading
from dataclasses import dataclass

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from models import AuditEvent, gen_id

logger = logging.getLogger("agentguard.audit")
_APPEND_LOCK = threading.RLock()

_FIELDS = {
    "request_id", "event_type", "agent_id", "agent_name", "user_id", "tool", "resource",
    "arguments_json", "decision", "risk_score", "risk_level", "threat_score",
    "policies_triggered", "execution_status", "approver", "result_json", "message",
}

# Explicit defaults must match the SQLAlchemy column defaults: the hash is
# computed before INSERT, when Python-side column defaults have not run yet.
_DEFAULTS = {
    "request_id": "", "agent_id": "", "agent_name": "", "user_id": "", "tool": "", "resource": "",
    "arguments_json": "{}", "decision": "", "risk_score": 0, "risk_level": "", "threat_score": 0,
    "policies_triggered": "", "execution_status": "", "approver": "", "result_json": "{}", "message": "",
}


@dataclass
class ChainStatus:
    verified: bool
    message: str
    events_checked: int = 0
    total_events: int = 0
    broken_at: str | None = None
    broken_seq: int | None = None
    head_hash: str = "GENESIS"

    def __iter__(self):
        # Backwards compatible with the original two-value unpacking.
        yield self.verified
        yield self.message

    def to_dict(self) -> dict:
        return {
            "verified": self.verified,
            "message": self.message,
            "events_checked": self.events_checked,
            "total_events": self.total_events,
            "broken_at": self.broken_at,
            "broken_seq": self.broken_seq,
            "head_hash": self.head_hash,
        }


def _last_hash(db: Session) -> str:
    last = db.query(AuditEvent).order_by(AuditEvent.seq.desc()).first()
    return last.current_event_hash if last else "GENESIS"


def record_event(db: Session, **kwargs) -> AuditEvent:
    """Append one hash-chained audit event.

    Serialization is guarded by a process lock and a unique index on
    ``previous_event_hash``; if two writers still race, the loser retries
    against the new chain head instead of corrupting the chain.
    """
    unknown = set(kwargs) - _FIELDS
    if unknown:
        raise TypeError(f"Unknown audit fields: {sorted(unknown)}")
    if "event_type" not in kwargs:
        raise ValueError("event_type is required")

    with _APPEND_LOCK:
        last_error: Exception | None = None
        for _attempt in range(6):
            try:
                prev_hash = _last_hash(db)
                payload = dict(_DEFAULTS)
                payload.update(kwargs)
                evt = AuditEvent(
                    id=gen_id("evt"),
                    previous_event_hash=prev_hash,
                    created_at=dt.datetime.now(dt.timezone.utc).replace(tzinfo=None),
                    **payload,
                )
                evt.current_event_hash = evt.compute_hash()
                db.add(evt)
                db.commit()
                db.refresh(evt)
                return evt
            except IntegrityError as exc:  # concurrent append won the race; retry on new head
                last_error = exc
                db.rollback()
        logger.error("Audit append failed after retries: %s", last_error)
        raise RuntimeError("Unable to append audit event") from last_error


def verify_chain(db: Session) -> ChainStatus:
    """Walk the whole audit log in seq order and verify every link and content hash."""
    events = db.query(AuditEvent).order_by(AuditEvent.seq.asc()).all()
    total = len(events)
    prev = "GENESIS"
    for index, evt in enumerate(events, start=1):
        if evt.previous_event_hash != prev:
            return ChainStatus(
                False,
                f"Chain broken at event {evt.id} (seq {evt.seq}): previous_event_hash mismatch",
                events_checked=index - 1, total_events=total, broken_at=evt.id, broken_seq=evt.seq,
                head_hash=events[-1].current_event_hash or "GENESIS",
            )
        if evt.compute_hash() != evt.current_event_hash:
            return ChainStatus(
                False,
                f"Chain broken at event {evt.id} (seq {evt.seq}): content hash mismatch (record tampered)",
                events_checked=index - 1, total_events=total, broken_at=evt.id, broken_seq=evt.seq,
                head_hash=events[-1].current_event_hash or "GENESIS",
            )
        prev = evt.current_event_hash
    return ChainStatus(
        True,
        f"Verified {total} events -- chain intact",
        events_checked=total, total_events=total, head_hash=prev,
    )


def head_hash(db: Session) -> str:
    return _last_hash(db)


def explain_block(reason: str, tool: str, arguments: dict) -> str:
    return f"BLOCKED: {reason} (requested tool='{tool}', arguments={json.dumps(arguments, default=str)})"
