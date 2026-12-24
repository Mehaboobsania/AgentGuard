"""Authenticated WebSocket feed for live console updates."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

import auth
from database import SessionLocal
from ws_manager import manager

router = APIRouter()


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """Live event stream. Requires a valid operator session cookie."""
    token = websocket.cookies.get(auth.SESSION_COOKIE)
    db = SessionLocal()
    try:
        user = auth.user_from_session_token(db, token)
    finally:
        db.close()

    if not user:
        # Reject the handshake; no unauthenticated listener can observe events.
        await websocket.close(code=4401)
        return

    manager.set_loop(asyncio.get_running_loop())
    await manager.connect(websocket)
    try:
        await websocket.send_json({
            "event_type": "connected",
            "user": {"name": user.name, "role": user.role},
        })
        while True:
            message = await websocket.receive_text()
            if message == "ping":
                await websocket.send_json({"event_type": "pong"})
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)
