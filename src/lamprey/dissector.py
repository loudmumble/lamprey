"""Protocol dissection and deep packet inspection.

Identifies application-layer protocols from TCP/UDP payload content,
extracts metadata, and produces structured protocol annotations.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from lamprey.capture import ParsedPacket


class AppProtocol(str, Enum):
    """Detected application-layer protocols."""

    HTTP = "http"
    HTTPS = "https"
    DNS = "dns"
    SSH = "ssh"
    FTP = "ftp"
    SMTP = "smtp"
    IMAP = "imap"
    POP3 = "pop3"
    TELNET = "telnet"
    MYSQL = "mysql"
    POSTGRES = "postgres"
    REDIS = "redis"
    UNKNOWN = "unknown"


# Well-known port to protocol mapping
PORT_MAP: dict[int, AppProtocol] = {
    80: AppProtocol.HTTP,
    443: AppProtocol.HTTPS,
    53: AppProtocol.DNS,
    22: AppProtocol.SSH,
    21: AppProtocol.FTP,
    25: AppProtocol.SMTP,
    587: AppProtocol.SMTP,
    143: AppProtocol.IMAP,
    993: AppProtocol.IMAP,
    110: AppProtocol.POP3,
    995: AppProtocol.POP3,
    23: AppProtocol.TELNET,
    3306: AppProtocol.MYSQL,
    5432: AppProtocol.POSTGRES,
    6379: AppProtocol.REDIS,
}

# Payload signature patterns (compiled once)
_HTTP_REQUEST = re.compile(
    rb"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT)\s+\S+\s+HTTP/"
)
_HTTP_RESPONSE = re.compile(rb"^HTTP/\d\.\d\s+\d{3}")
_SSH_BANNER = re.compile(rb"^SSH-\d\.\d")
_FTP_BANNER = re.compile(rb"^220[\s-]")
_SMTP_BANNER = re.compile(rb"^(220|250|354|EHLO|HELO|MAIL FROM|RCPT TO)", re.IGNORECASE)
_MYSQL_GREETING = re.compile(rb"^.\x00\x00\x00\x0a")  # MySQL greeting packet
_REDIS_CMD = re.compile(rb"^\*\d+\r\n\$\d+\r\n")  # RESP protocol


@dataclass
class DissectionResult:
    """Result of protocol dissection on a single packet."""

    protocol: AppProtocol
    confidence: float  # 0.0 - 1.0
    method: str  # "port", "signature", "heuristic"
    metadata: dict = field(default_factory=dict)
    raw_hint: Optional[str] = None

    @property
    def is_cleartext(self) -> bool:
        """True if the protocol typically carries unencrypted traffic."""
        return self.protocol in {
            AppProtocol.HTTP,
            AppProtocol.FTP,
            AppProtocol.TELNET,
            AppProtocol.SMTP,
            AppProtocol.POP3,
            AppProtocol.IMAP,
            AppProtocol.REDIS,
        }

    def summary(self) -> dict:
        return {
            "protocol": self.protocol.value,
            "confidence": self.confidence,
            "method": self.method,
            "cleartext": self.is_cleartext,
            **self.metadata,
        }


class ProtocolDissector:
    """Identifies application-layer protocols from packets.

    Uses a combination of well-known port mapping and payload signature
    matching for accurate protocol identification.
    """

    def __init__(self, prefer_signature: bool = True) -> None:
        """Initialize the dissector.

        Args:
            prefer_signature: If True, payload signatures override port mapping.
        """
        self.prefer_signature = prefer_signature
        self._stats: dict[str, int] = {}

    def dissect(self, packet: ParsedPacket) -> DissectionResult:
        """Dissect a single packet to identify its application protocol.

        Args:
            packet: A ParsedPacket with optional TCP/IP headers.

        Returns:
            DissectionResult with protocol identification.
        """
        sig_result = self._check_signature(packet.payload) if packet.payload else None
        port_result = self._check_port(packet)

        if sig_result and port_result:
            if self.prefer_signature:
                result = sig_result
            else:
                result = port_result
        elif sig_result:
            result = sig_result
        elif port_result:
            result = port_result
        else:
            result = DissectionResult(
                protocol=AppProtocol.UNKNOWN,
                confidence=0.0,
                method="none",
            )

        self._stats[result.protocol.value] = (
            self._stats.get(result.protocol.value, 0) + 1
        )
        return result

    def dissect_many(self, packets: list[ParsedPacket]) -> list[DissectionResult]:
        """Dissect a batch of packets."""
        return [self.dissect(p) for p in packets]

    def get_stats(self) -> dict[str, int]:
        """Return protocol detection statistics."""
        return dict(self._stats)

    def reset_stats(self) -> None:
        """Clear accumulated statistics."""
        self._stats.clear()

    def _check_port(self, packet: ParsedPacket) -> Optional[DissectionResult]:
        """Identify protocol by well-known port."""
        if not packet.tcp:
            return None

        for port in (packet.tcp.dst_port, packet.tcp.src_port):
            if port in PORT_MAP:
                return DissectionResult(
                    protocol=PORT_MAP[port],
                    confidence=0.6,
                    method="port",
                    metadata={"matched_port": port},
                )
        return None

    def _check_signature(self, payload: bytes) -> Optional[DissectionResult]:
        """Identify protocol by payload signature matching."""
        if not payload:
            return None

        if _HTTP_REQUEST.match(payload):
            method_match = _HTTP_REQUEST.match(payload)
            method = method_match.group(1).decode() if method_match else "?"
            return DissectionResult(
                protocol=AppProtocol.HTTP,
                confidence=0.95,
                method="signature",
                metadata={"http_method": method},
                raw_hint=payload[:80].decode(errors="replace"),
            )

        if _HTTP_RESPONSE.match(payload):
            return DissectionResult(
                protocol=AppProtocol.HTTP,
                confidence=0.95,
                method="signature",
                metadata={"http_direction": "response"},
                raw_hint=payload[:80].decode(errors="replace"),
            )

        if _SSH_BANNER.match(payload):
            banner = payload.split(b"\r\n")[0].decode(errors="replace")
            return DissectionResult(
                protocol=AppProtocol.SSH,
                confidence=0.99,
                method="signature",
                metadata={"ssh_banner": banner},
            )

        if _FTP_BANNER.match(payload):
            return DissectionResult(
                protocol=AppProtocol.FTP,
                confidence=0.85,
                method="signature",
            )

        if _SMTP_BANNER.match(payload):
            return DissectionResult(
                protocol=AppProtocol.SMTP,
                confidence=0.80,
                method="signature",
            )

        if _REDIS_CMD.match(payload):
            return DissectionResult(
                protocol=AppProtocol.REDIS,
                confidence=0.90,
                method="signature",
            )

        return None
