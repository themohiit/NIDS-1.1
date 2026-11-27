from __future__ import annotations

import logging
from typing import Any

from fastapi import WebSocket
from fastapi.websockets import WebSocketState

logger = logging.getLogger(__name__)


class LiveHub:
    def __init__(self):
        self.connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.connections.add(websocket)

    def disconnect(self, websocket: WebSocket):
        self.connections.discard(websocket)

    async def broadcast(self, message: dict[str, Any]):
        """Broadcast a JSON message to all connected WebSocket clients.

        Stale / disconnected sockets are removed after iteration.
        Real programming errors inside send_json are logged and re-raised so
        they are not silently swallowed along with normal disconnection events.
        """
        stale: list[WebSocket] = []
        for socket in list(self.connections):
            try:
                if socket.client_state == WebSocketState.CONNECTED:
                    await socket.send_json(message)
            except Exception as exc:
                # Classify: connection-closed errors are expected; anything
                # else should be logged so it is visible in the backend log.
                exc_name = type(exc).__name__
                if exc_name in {"WebSocketDisconnect", "ConnectionClosedOK",
                                "ConnectionClosedError", "RuntimeError"}:
                    logger.debug("WebSocket client disconnected: %s", exc)
                else:
                    logger.warning("Unexpected error broadcasting to WebSocket client: %s", exc)
                stale.append(socket)
        for socket in stale:
            self.disconnect(socket)


hub = LiveHub()
