"""Credential and sensitive data detection in network traffic.

Scans packet payloads for leaked credentials, API keys, tokens,
and other sensitive data patterns commonly found in cleartext protocols.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from lamprey.capture import ParsedPacket


class CredentialType(str, Enum):
    """Types of detected credentials."""

    PASSWORD = "password"
    API_KEY = "api_key"
    BEARER_TOKEN = "bearer_token"
    BASIC_AUTH = "basic_auth"
    COOKIE_SESSION = "cookie_session"
    AWS_KEY = "aws_key"
    PRIVATE_KEY = "private_key"
    DATABASE_URI = "database_uri"
    GENERIC_SECRET = "generic_secret"


class Severity(str, Enum):
    """Severity level of a credential finding."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_MAP: dict[CredentialType, Severity] = {
    CredentialType.PASSWORD: Severity.CRITICAL,
    CredentialType.API_KEY: Severity.HIGH,
    CredentialType.BEARER_TOKEN: Severity.HIGH,
    CredentialType.BASIC_AUTH: Severity.CRITICAL,
    CredentialType.COOKIE_SESSION: Severity.MEDIUM,
    CredentialType.AWS_KEY: Severity.CRITICAL,
    CredentialType.PRIVATE_KEY: Severity.CRITICAL,
    CredentialType.DATABASE_URI: Severity.CRITICAL,
    CredentialType.GENERIC_SECRET: Severity.MEDIUM,
}


@dataclass
class CredentialFinding:
    """A detected credential or sensitive data leak."""

    credential_type: CredentialType
    severity: Severity
    matched_value: str  # redacted excerpt
    context: str  # surrounding text (redacted)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    timestamp: Optional[float] = None

    def summary(self) -> dict:
        return {
            "type": self.credential_type.value,
            "severity": self.severity.value,
            "value_hint": self.matched_value[:8] + "..."
            if len(self.matched_value) > 8
            else self.matched_value,
            "src": f"{self.src_ip}:{self.src_port}" if self.src_ip else None,
            "dst": f"{self.dst_ip}:{self.dst_port}" if self.dst_ip else None,
        }


# Pattern definitions: (regex, CredentialType, group index for matched value)
_PATTERNS: list[tuple[re.Pattern, CredentialType]] = [
    (
        re.compile(
            rb"(?:password|passwd|pwd)\s*[=:]\s*([^\s&;\"']{3,})", re.IGNORECASE
        ),
        CredentialType.PASSWORD,
    ),
    (
        re.compile(
            rb"Authorization:\s*Bearer\s+([A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE
        ),
        CredentialType.BEARER_TOKEN,
    ),
    (
        re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/]+=*)", re.IGNORECASE),
        CredentialType.BASIC_AUTH,
    ),
    (
        re.compile(rb"(?:api[_-]?key|apikey)\s*[=:]\s*([^\s&;\"']{8,})", re.IGNORECASE),
        CredentialType.API_KEY,
    ),
    (
        re.compile(
            rb"(?:Set-Cookie|Cookie):\s*(?:session|sid|token|auth)\s*=\s*([^\s;]{8,})",
            re.IGNORECASE,
        ),
        CredentialType.COOKIE_SESSION,
    ),
    (re.compile(rb"(AKIA[0-9A-Z]{16})", re.IGNORECASE), CredentialType.AWS_KEY),
    (
        re.compile(rb"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----", re.IGNORECASE),
        CredentialType.PRIVATE_KEY,
    ),
    (
        re.compile(rb"(?:postgres|mysql|mongodb)://\S+:\S+@\S+", re.IGNORECASE),
        CredentialType.DATABASE_URI,
    ),
    (
        re.compile(
            rb"(?:secret|token|access_token)\s*[=:]\s*([^\s&;\"']{8,})", re.IGNORECASE
        ),
        CredentialType.GENERIC_SECRET,
    ),
]


def _redact(value: str, keep: int = 4) -> str:
    """Redact a string, keeping only the first `keep` characters."""
    if len(value) <= keep:
        return value
    return value[:keep] + "*" * min(len(value) - keep, 12)


class CredentialDetector:
    """Detects credentials and sensitive data in packet payloads.

    Scans raw payload bytes against a library of regex patterns
    for common credential formats.
    """

    def __init__(self, redact: bool = True) -> None:
        """Initialize the detector.

        Args:
            redact: If True, redact matched values in findings.
        """
        self.redact = redact
        self.findings: list[CredentialFinding] = []

    def scan_payload(self, payload: bytes) -> list[CredentialFinding]:
        """Scan a raw payload for credential patterns.

        Args:
            payload: Raw bytes to scan.

        Returns:
            List of CredentialFinding objects for each match.
        """
        results = []
        text = payload  # keep as bytes for regex matching

        for pattern, cred_type in _PATTERNS:
            for match in pattern.finditer(text):
                matched_raw = match.group(1) if match.lastindex else match.group(0)
                matched_str = matched_raw.decode(errors="replace")

                if self.redact:
                    matched_str = _redact(matched_str)

                context_start = max(0, match.start() - 20)
                context_end = min(len(text), match.end() + 20)
                context_raw = text[context_start:context_end].decode(errors="replace")
                if self.redact:
                    context_raw = _redact(context_raw, keep=10)

                finding = CredentialFinding(
                    credential_type=cred_type,
                    severity=SEVERITY_MAP[cred_type],
                    matched_value=matched_str,
                    context=context_raw,
                )
                results.append(finding)

        return results

    def scan_packet(self, packet: ParsedPacket) -> list[CredentialFinding]:
        """Scan a parsed packet for credentials.

        Extracts IP/port info and scans the payload.

        Args:
            packet: A ParsedPacket to scan.

        Returns:
            List of CredentialFinding objects.
        """
        if not packet.payload:
            return []

        findings = self.scan_payload(packet.payload)

        for f in findings:
            f.timestamp = packet.timestamp
            if packet.ip:
                f.src_ip = packet.ip.src_ip
                f.dst_ip = packet.ip.dst_ip
            if packet.tcp:
                f.src_port = packet.tcp.src_port
                f.dst_port = packet.tcp.dst_port

        self.findings.extend(findings)
        return findings

    def scan_many(self, packets: list[ParsedPacket]) -> list[CredentialFinding]:
        """Scan multiple packets for credentials."""
        all_findings = []
        for pkt in packets:
            all_findings.extend(self.scan_packet(pkt))
        return all_findings

    def get_findings(self) -> list[CredentialFinding]:
        """Return all accumulated findings."""
        return list(self.findings)

    def clear(self) -> None:
        """Clear all accumulated findings."""
        self.findings.clear()

    def stats(self) -> dict:
        """Return finding statistics by type and severity."""
        by_type: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for f in self.findings:
            by_type[f.credential_type.value] = (
                by_type.get(f.credential_type.value, 0) + 1
            )
            by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
        return {
            "by_type": by_type,
            "by_severity": by_severity,
            "total": len(self.findings),
        }
