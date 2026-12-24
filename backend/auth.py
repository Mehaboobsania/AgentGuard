"""
Authentication and role-based access control.

Two independent identity planes:

* **Agents** authenticate with an AgentGuard-issued API key
  (``Authorization: Bearer ag_...``). Only a SHA-256 hash is stored. The key
  maps to exactly one agent; a body-supplied ``agent_id`` can never select a
  different agent.

* **Console operators** (roles ``admin``, ``approver``, ``auditor``) sign in
  with an operator API key. A successful login creates a server-side session
  and sets an HttpOnly cookie. Operator keys may also be sent as a Bearer
  token for API clients and automated tests.

Role policy:
  admin    -- full control (agents, policies, settings, approvals, kill switch)
  approver -- read everything, decide approvals, run sandbox, acknowledge alerts
  auditor  -- read-only, including audit log export and chain verification
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Callable, Optional

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

import audit
from config import settings
from database import get_db
from models import AdminSession, Agent, AgentCredential, User, now
from security import generate_session_token, hash_secret

logger = logging.getLogger("agentguard.auth")

SESSION_COOKIE = "ag_session"
VALID_ROLES = ("admin", "approver", "auditor")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def extract_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    return parts[1].strip()


def _unauthorized(detail: str, headers: Optional[dict] = None) -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail, headers=headers)


# ---------------------------------------------------------------------------
# Agent authentication
# ---------------------------------------------------------------------------
def authenticate_agent(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Agent:
    """Resolve an agent from its Bearer API key. Raises 401 on any failure.

    Note: a valid credential for a DISABLED/KILLED agent still authenticates so
    the gateway can record and explain the denial through the policy engine.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise _unauthorized("Missing or malformed Authorization header", {"WWW-Authenticate": "Bearer"})
    raw_key = authorization.split(" ", 1)[1].strip()
    if not raw_key:
        raise _unauthorized("Missing or malformed Authorization header", {"WWW-Authenticate": "Bearer"})

    key_hash = hash_secret(raw_key)
    cred = (
        db.query(AgentCredential)
        .filter(AgentCredential.key_hash == key_hash, AgentCredential.revoked == False)  # noqa: E712
        .first()
    )
    if not cred:
        raise _unauthorized("Invalid or revoked API key", {"WWW-Authenticate": "Bearer"})
    if cred.expires_at is not None and cred.expires_at <= now():
        raise _unauthorized("API key has expired", {"WWW-Authenticate": "Bearer"})

    agent = db.query(Agent).filter(Agent.id == cred.agent_id).first()
    if not agent:
        raise _unauthorized("Agent not found for credential", {"WWW-Authenticate": "Bearer"})

    # Track credential use without creating write contention on every request.
    touched = cred.last_used_at
    agent_seen = agent.last_seen_at
    current = now()
    try:
        if touched is None or (current - touched).total_seconds() > 30:
            cred.last_used_at = current
            agent.last_seen_at = current
            if agent_seen is None or (current - agent_seen).total_seconds() > 30:
                agent.last_seen_at = current
            db.commit()
    except Exception:  # pragma: no cover - non-critical bookkeeping
        db.rollback()

    return agent


# ---------------------------------------------------------------------------
# Operator authentication
# ---------------------------------------------------------------------------
def authenticate_operator_key(db: Session, raw_key: Optional[str]) -> Optional[User]:
    """Return the active operator owning this API key, else None."""
    if not raw_key:
        return None
    user = (
        db.query(User)
        .filter(User.api_key_hash == hash_secret(raw_key), User.is_active == True)  # noqa: E712
        .first()
    )
    return user


def create_session(db: Session, user: User, request: Optional[Request] = None) -> tuple[str, AdminSession]:
    raw_token = generate_session_token()
    expires_at = now() + dt.timedelta(hours=settings.session_ttl_hours)
    session = AdminSession(
        user_id=user.id,
        token_hash=hash_secret(raw_token),
        expires_at=expires_at,
        ip_address=(request.client.host if request and request.client else "")[:64],
        user_agent=((request.headers.get("user-agent") if request else "") or "")[:300],
    )
    db.add(session)
    user.last_login_at = now()
    db.commit()
    db.refresh(session)
    return raw_token, session


def user_from_session_token(db: Session, raw_token: Optional[str]) -> Optional[User]:
    if not raw_token:
        return None
    session = (
        db.query(AdminSession)
        .filter(AdminSession.token_hash == hash_secret(raw_token), AdminSession.revoked_at.is_(None))
        .first()
    )
    if not session or session.expires_at <= now():
        return None
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True).first()  # noqa: E712
    return user


def revoke_session_token(db: Session, raw_token: Optional[str]) -> Optional[AdminSession]:
    if not raw_token:
        return None
    session = (
        db.query(AdminSession)
        .filter(AdminSession.token_hash == hash_secret(raw_token), AdminSession.revoked_at.is_(None))
        .first()
    )
    if session:
        session.revoked_at = now()
        db.commit()
    return session


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate a console operator from a Bearer key or the session cookie.

    An explicit ``Authorization: Bearer`` header takes precedence over a
    browser session cookie, so API clients are never silently downgraded to
    whoever happens to be signed in on the machine.
    """
    bearer = extract_bearer(authorization)
    if bearer:
        user = authenticate_operator_key(db, bearer)
        if user:
            return user
        raise _unauthorized("Invalid operator API key", {"WWW-Authenticate": "Bearer"})

    raw_token = request.cookies.get(SESSION_COOKIE)
    if raw_token:
        user = user_from_session_token(db, raw_token)
        if user:
            return user
        raise _unauthorized("Session expired or invalid -- please sign in again")

    raise _unauthorized("Operator authentication required", {"WWW-Authenticate": "Bearer"})


def require_roles(*roles: str) -> Callable[..., User]:
    allowed = set(roles)

    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' is not permitted to perform this action (requires: {', '.join(sorted(allowed))})",
            )
        return user

    return dependency


require_admin = require_roles("admin")
require_approver = require_roles("admin", "approver")
require_reader = require_roles("admin", "approver", "auditor")


def user_public(user: User) -> dict:
    return {
        "id": user.id,
        "name": user.name,
        "role": user.role,
        "is_active": bool(user.is_active),
        "key_prefix": user.key_prefix or "",
        "last_login_at": user.last_login_at,
        "created_at": user.created_at,
    }


def set_session_cookie(response, raw_token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=raw_token,
        httponly=True,
        secure=settings.is_production(),
        samesite="lax",
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )


def clear_session_cookie(response) -> None:
    response.delete_cookie(key=SESSION_COOKIE, path="/")


def record_login(db: Session, user: Optional[User], success: bool, ip: str = "") -> None:
    try:
        audit.record_event(
            db,
            event_type="operator_login" if success else "operator_login_failed",
            user_id=user.id if user else "",
            agent_name=user.name if user else "",
            decision="ALLOW" if success else "DENY",
            message=(
                f"Operator '{user.name}' ({user.role}) signed in from {ip or 'unknown'}"
                if success and user
                else f"Failed operator sign-in attempt from {ip or 'unknown'}"
            ),
        )
    except Exception:  # pragma: no cover - login must not fail on audit trouble
        logger.exception("Could not record login audit event")
