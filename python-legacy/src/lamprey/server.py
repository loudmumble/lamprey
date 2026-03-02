from __future__ import annotations
import logging

logger = logging.getLogger(__name__)
"""WebSocket server for real-time traffic streaming.

Provides a lightweight WebSocket server that streams analysis results
to browser-based dashboards or other consumers.
"""


import asyncio
import json
import threading
from dataclasses import dataclass, field
from typing import Any, Optional

import websockets


@dataclass
class WSMessage:
    """A WebSocket message payload."""

    event: str
    data: dict = field(default_factory=dict)
    timestamp: Optional[float] = None

    def to_json(self) -> str:
        """Serialize to JSON string."""
        payload = {"event": self.event, "data": self.data}
        if self.timestamp is not None:
            payload["timestamp"] = self.timestamp
        return json.dumps(payload, default=str)

    @classmethod
    def from_json(cls, raw: str) -> "WSMessage":
        """Parse a WSMessage from a JSON string."""
        parsed = json.loads(raw)
        return cls(
            event=parsed.get("event", "unknown"),
            data=parsed.get("data", {}),
            timestamp=parsed.get("timestamp"),
        )


@dataclass
class WSClient:
    """Represents a connected WebSocket client."""

    client_id: str
    subscriptions: set[str] = field(default_factory=set)
    message_count: int = 0

    def subscribe(self, event: str) -> None:
        """Subscribe to an event type."""
        self.subscriptions.add(event)

    def unsubscribe(self, event: str) -> None:
        """Unsubscribe from an event type."""
        self.subscriptions.discard(event)

    def is_subscribed(self, event: str) -> bool:
        """Check if client is subscribed to an event."""
        if not self.subscriptions:
            return True  # no filters = subscribe to all
        return event in self.subscriptions


class StreamServer:
    """WebSocket-based streaming server for real-time analysis output.

    Manages client connections, subscriptions, and message broadcasting.
    Runs a real async WebSocket server in a background thread.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.host = host
        self.port = port
        self.clients: dict[str, WSClient] = {}
        self._message_log: list[WSMessage] = []
        self._running = False
        self._ws_clients: set[Any] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._server: Any = None
        self._events_broadcast: int = 0
        self._started_event: Optional[threading.Event] = None

    def add_client(self, client_id: str) -> WSClient:
        """Register a new client connection.

        Args:
            client_id: Unique identifier for the client.

        Returns:
            The created WSClient.
        """
        client = WSClient(client_id=client_id)
        self.clients[client_id] = client
        return client

    def remove_client(self, client_id: str) -> bool:
        """Remove a client connection.

        Args:
            client_id: ID of the client to remove.

        Returns:
            True if client was found and removed.
        """
        if client_id in self.clients:
            del self.clients[client_id]
            return True
        return False

    async def _handler(self, websocket: Any) -> None:
        """Handle a WebSocket client connection."""
        self._ws_clients.add(websocket)
        try:
            async for _message in websocket:
                pass  # Keep connection alive; clients are consumers
        except websockets.exceptions.ConnectionClosed as e:
            logger.debug("Exception caught: %s", e)
        finally:
            self._ws_clients.discard(websocket)

    def broadcast(self, message: WSMessage) -> list[str]:
        """Broadcast a message to all subscribed clients.

        Args:
            message: The WSMessage to broadcast.

        Returns:
            List of client_ids that received the message.
        """
        self._message_log.append(message)
        self._events_broadcast += 1
        recipients = []
        for cid, client in self.clients.items():
            if client.is_subscribed(message.event):
                client.message_count += 1
                recipients.append(cid)

        # Send to real WebSocket connections
        if self._ws_clients and self._loop and self._running:
            json_msg = message.to_json()

            async def _send_all() -> None:
                disconnected: set[Any] = set()
                for ws in list(self._ws_clients):
                    try:
                        await ws.send(json_msg)
                    except Exception:
                        disconnected.add(ws)
                self._ws_clients -= disconnected

            try:
                asyncio.run_coroutine_threadsafe(_send_all(), self._loop)
            except Exception as e:
                logger.debug("Exception caught: %s", e)

        return recipients

    def get_client_count(self) -> int:
        """Return number of connected clients."""
        return len(self.clients)

    def get_message_log(self, limit: int = 100) -> list[WSMessage]:
        """Return recent broadcast messages."""
        return self._message_log[-limit:]

    def get_server_info(self) -> dict:
        """Return server configuration and status."""
        return {
            "host": self.host,
            "port": self.port,
            "clients": self.get_client_count(),
            "total_messages": len(self._message_log),
            "running": self._running,
        }

    def status(self) -> dict:
        """Return server status with WebSocket connection info."""
        return {
            "running": self._running,
            "port": self.port,
            "connected_clients": len(self._ws_clients),
            "events_broadcast": self._events_broadcast,
        }

    def start(self) -> dict:
        """Start the WebSocket server in a background thread.

        Returns:
            Server info dict.
        """
        self._running = True
        self._loop = asyncio.new_event_loop()
        self._started_event = threading.Event()

        async def _run_server() -> None:
            self._server = await websockets.serve(self._handler, self.host, self.port)
            # Signal that the server is bound and ready
            self._started_event.set()
            # Keep running until the server is closed
            await self._server.wait_closed()

        def _thread_target() -> None:
            asyncio.set_event_loop(self._loop)
            try:
                self._loop.run_until_complete(_run_server())
            except Exception as e:
                logger.debug("Exception caught: %s", e)

        self._thread = threading.Thread(target=_thread_target, daemon=True)
        self._thread.start()

        # Wait for the server to actually bind before returning
        self._started_event.wait(timeout=5.0)

        return self.get_server_info()

    def stop(self) -> dict:
        """Stop the WebSocket server and clean up.

        Returns:
            Server info dict.
        """
        self._running = False

        if self._server and self._loop and not self._loop.is_closed():
            # Close all WebSocket connections and the server
            async def _shutdown() -> None:
                for ws in list(self._ws_clients):
                    try:
                        await ws.close()
                    except Exception as e:
                        logger.debug("Exception caught: %s", e)
                self._server.close()
                await self._server.wait_closed()

            try:
                future = asyncio.run_coroutine_threadsafe(_shutdown(), self._loop)
                future.result(timeout=5.0)
            except Exception as e:
                logger.debug("Exception caught: %s", e)

            self._loop.call_soon_threadsafe(self._loop.stop)

        if self._thread:
            self._thread.join(timeout=5.0)
            self._thread = None

        if self._loop and not self._loop.is_closed():
            self._loop.close()
        self._loop = None
        self._server = None

        self._ws_clients.clear()
        self.clients.clear()
        return self.get_server_info()
