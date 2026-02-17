"""WebSocket server for real-time traffic streaming.

Provides a lightweight WebSocket server that streams analysis results
to browser-based dashboards or other consumers.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional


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
    This is the synchronous control plane — actual WebSocket I/O
    requires an async runtime (not included to keep dependencies light).
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.host = host
        self.port = port
        self.clients: dict[str, WSClient] = {}
        self._message_log: list[WSMessage] = []
        self._running = False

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

    def broadcast(self, message: WSMessage) -> list[str]:
        """Broadcast a message to all subscribed clients.

        Args:
            message: The WSMessage to broadcast.

        Returns:
            List of client_ids that received the message.
        """
        self._message_log.append(message)
        recipients = []
        for cid, client in self.clients.items():
            if client.is_subscribed(message.event):
                client.message_count += 1
                recipients.append(cid)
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

    def start(self) -> dict:
        """Mark the server as running (actual I/O is async).

        Returns:
            Server info dict.
        """
        self._running = True
        return self.get_server_info()

    def stop(self) -> dict:
        """Mark the server as stopped.

        Returns:
            Server info dict.
        """
        self._running = False
        self.clients.clear()
        return self.get_server_info()
