"""Operator authentication: login, logout, and current-user lookup."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

import audit
import auth
from database import get_db
from models import User
from schemas import LoginRequest

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    """Exchange an operator API key for an HttpOnly session cookie."""
    ip = request.client.host if request.client else ""
    user = auth.authenticate_operator_key(db, body.api_key.strip())
    if not user:
        auth.record_login(db, None, False, ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid operator API key")
    raw_token, session = auth.create_session(db, user, request)
    auth.set_session_cookie(response, raw_token)
    auth.record_login(db, user, True, ip)
    return {"user": auth.user_public(user), "expires_at": session.expires_at}


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    """Revoke the current session (if any) and clear the cookie. Always succeeds."""
    raw_token = request.cookies.get(auth.SESSION_COOKIE)
    user = auth.user_from_session_token(db, raw_token) if raw_token else None
    if raw_token:
        auth.revoke_session_token(db, raw_token)
    auth.clear_session_cookie(response)
    if user:
        try:
            audit.record_event(
                db, event_type="operator_logout", user_id=user.id, decision="ALLOW",
                message=f"Operator '{user.name}' signed out",
            )
        except Exception:
            pass
    return {"status": "signed_out"}


@router.get("/me")
def me(user: User = Depends(auth.get_current_user)):
    return {"user": auth.user_public(user)}
