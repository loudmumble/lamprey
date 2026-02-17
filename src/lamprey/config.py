"""Configuration management for Lamprey."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field


class OutputFormat(str, Enum):
    """Supported output formats."""

    JSON = "json"
    TABLE = "table"
    CSV = "csv"
    YAML = "yaml"


class LampreyConfig(BaseModel):
    """Central configuration for Lamprey analysis sessions."""

    interface: str = Field(
        default="eth0", description="Network interface for live capture"
    )
    bpf_filter: str = Field(default="", description="BPF filter expression")
    ollama_url: str = Field(
        default="http://localhost:11434", description="Ollama API endpoint"
    )
    output_format: OutputFormat = Field(
        default=OutputFormat.JSON, description="Output format"
    )
    pcap_path: Optional[Path] = Field(
        default=None, description="Path to PCAP file for offline analysis"
    )
    max_packets: int = Field(
        default=10000, description="Maximum packets to capture/analyze"
    )
    anomaly_threshold: float = Field(
        default=2.0, description="Standard deviation threshold for anomaly detection"
    )
    credential_scan: bool = Field(
        default=True, description="Enable credential detection"
    )
    ws_host: str = Field(default="127.0.0.1", description="WebSocket server bind host")
    ws_port: int = Field(default=8765, description="WebSocket server bind port")

    def to_bpf(self) -> str:
        """Return the effective BPF filter string."""
        return self.bpf_filter.strip()

    def is_live(self) -> bool:
        """Check if this config targets live capture vs PCAP file."""
        return self.pcap_path is None

    def summary(self) -> dict:
        """Return a summary dict of active configuration."""
        return {
            "mode": "live" if self.is_live() else "offline",
            "interface": self.interface if self.is_live() else str(self.pcap_path),
            "bpf_filter": self.bpf_filter or "(none)",
            "output_format": self.output_format.value,
            "max_packets": self.max_packets,
            "anomaly_threshold": self.anomaly_threshold,
            "credential_scan": self.credential_scan,
        }
