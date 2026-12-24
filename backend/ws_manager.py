"""Broadcast live events to authenticated console WebSocket clients."""
from __future__ import annotations

import asyncio
import json
import logging
from typing import List

from fastapi import WebSocket

logger = logging.getLogger("agentguard.ws")


class ConnectionManager:
    def __init__(self) -> None:
        self.active: List[WebSocket] = []
        self.loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        self.loop = loop

    @property
    def client_count(self) -> int:
        return len(self.active)

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict) -> None:
        payload = json.dumps(message, default=str)
        dead = []
        for ws in list(self.active):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

    def broadcast_sync(self, message: dict) -> None:
        """Schedule a broadcast from synchronous request-handling code.

        Sync endpoints run in FastAPI's threadpool, which has no running event
        loop; posting to the loop captured at startup makes live updates work.
        """
        if not self.active:
            return
        loop = self.loop
        if loop is None or not loop.is_running():
            return
        try:
            asyncio.run_coroutine_threadsafe(self.broadcast(message), loop)
        except RuntimeError:  # pragma: no cover - loop shutting down
            pass


manager = ConnectionManager()
