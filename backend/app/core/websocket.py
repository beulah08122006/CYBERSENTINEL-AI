import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import WebSocket


class SOCConnectionManager:
    """Manages authenticated WebSocket clients for live SOC telemetry broadcasts."""

    def __init__(self) -> None:
        self.active_connections: Dict[WebSocket, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, *, username: str, role: str) -> None:
        await websocket.accept()
        async with self._lock:
            self.active_connections[websocket] = {
                "username": username,
                "role": role,
                "connected_at": datetime.now(timezone.utc).isoformat(),
            }

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self.active_connections.pop(websocket, None)

    async def broadcast(self, event_type: str, payload: Dict[str, Any]) -> None:
        message = {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        async with self._lock:
            targets = list(self.active_connections.keys())

        stale: List[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                for ws in stale:
                    self.active_connections.pop(ws, None)


ws_manager = SOCConnectionManager()
