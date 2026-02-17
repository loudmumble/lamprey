"""Traffic analysis report generation.

Produces structured reports in JSON, Markdown, and CSV formats
from analysis results across all Lamprey modules.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from lamprey.anomaly import Anomaly
from lamprey.config import OutputFormat
from lamprey.detector import CredentialFinding
from lamprey.dissector import DissectionResult
from lamprey.target import HostProfile


@dataclass
class ReportSection:
    """A section within a traffic report."""

    title: str
    data: list[dict] = field(default_factory=list)
    summary: Optional[str] = None

    def add(self, item: dict) -> None:
        """Add a data item to this section."""
        self.data.append(item)

    @property
    def count(self) -> int:
        return len(self.data)


@dataclass
class TrafficReport:
    """Complete traffic analysis report."""

    title: str = "Lamprey Traffic Analysis Report"
    generated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    packet_count: int = 0
    duration_seconds: float = 0.0
    sections: list[ReportSection] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    def add_section(self, section: ReportSection) -> None:
        """Add a section to the report."""
        self.sections.append(section)

    def to_dict(self) -> dict:
        """Convert the full report to a dict."""
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "packet_count": self.packet_count,
            "duration_seconds": self.duration_seconds,
            "metadata": self.metadata,
            "sections": [
                {
                    "title": s.title,
                    "count": s.count,
                    "summary": s.summary,
                    "data": s.data,
                }
                for s in self.sections
            ],
        }


class TrafficReporter:
    """Generates traffic analysis reports from collected results.

    Aggregates output from dissector, detector, anomaly detector,
    and target identifier into unified reports.
    """

    def __init__(self, output_format: OutputFormat = OutputFormat.JSON) -> None:
        self.output_format = output_format

    def build_report(
        self,
        *,
        dissections: Optional[list[DissectionResult]] = None,
        credentials: Optional[list[CredentialFinding]] = None,
        anomalies: Optional[list[Anomaly]] = None,
        hosts: Optional[list[HostProfile]] = None,
        packet_count: int = 0,
        duration: float = 0.0,
    ) -> TrafficReport:
        """Build a comprehensive report from all analysis results.

        Args:
            dissections: Protocol dissection results.
            credentials: Detected credentials.
            anomalies: Detected anomalies.
            hosts: Discovered host profiles.
            packet_count: Total packets analyzed.
            duration: Total capture duration in seconds.

        Returns:
            A TrafficReport object.
        """
        report = TrafficReport(
            packet_count=packet_count,
            duration_seconds=duration,
        )

        if dissections:
            section = ReportSection(title="Protocol Analysis")
            proto_counts: dict[str, int] = {}
            for d in dissections:
                proto_counts[d.protocol.value] = (
                    proto_counts.get(d.protocol.value, 0) + 1
                )
            for proto, count in sorted(proto_counts.items(), key=lambda x: -x[1]):
                section.add({"protocol": proto, "count": count})
            section.summary = f"{len(dissections)} packets analyzed, {len(proto_counts)} protocols detected"
            report.add_section(section)

        if credentials:
            section = ReportSection(title="Credential Detections")
            for c in credentials:
                section.add(c.summary())
            section.summary = f"{len(credentials)} credential(s) detected"
            report.add_section(section)

        if anomalies:
            section = ReportSection(title="Anomalies")
            for a in anomalies:
                section.add(a.summary())
            section.summary = f"{len(anomalies)} anomaly/anomalies detected"
            report.add_section(section)

        if hosts:
            section = ReportSection(title="Host Discovery")
            for h in hosts:
                section.add(h.summary())
            section.summary = f"{len(hosts)} host(s) discovered"
            report.add_section(section)

        return report

    def render(self, report: TrafficReport) -> str:
        """Render a report to the configured output format.

        Args:
            report: The TrafficReport to render.

        Returns:
            Formatted string output.
        """
        if self.output_format == OutputFormat.JSON:
            return self._render_json(report)
        elif self.output_format == OutputFormat.TABLE:
            return self._render_markdown(report)
        elif self.output_format == OutputFormat.CSV:
            return self._render_csv(report)
        elif self.output_format == OutputFormat.YAML:
            return self._render_yaml(report)
        else:
            return self._render_json(report)

    def _render_json(self, report: TrafficReport) -> str:
        """Render report as JSON."""
        return json.dumps(report.to_dict(), indent=2, default=str)

    def _render_markdown(self, report: TrafficReport) -> str:
        """Render report as Markdown table format."""
        lines = [f"# {report.title}", ""]
        lines.append(f"**Generated**: {report.generated_at}")
        lines.append(f"**Packets**: {report.packet_count}")
        lines.append(f"**Duration**: {report.duration_seconds:.2f}s")
        lines.append("")

        for section in report.sections:
            lines.append(f"## {section.title}")
            if section.summary:
                lines.append(f"*{section.summary}*")
            lines.append("")

            if section.data:
                headers = list(section.data[0].keys())
                lines.append("| " + " | ".join(headers) + " |")
                lines.append("| " + " | ".join("---" for _ in headers) + " |")
                for row in section.data:
                    vals = [str(row.get(h, "")) for h in headers]
                    lines.append("| " + " | ".join(vals) + " |")
                lines.append("")

        return "\n".join(lines)

    def _render_csv(self, report: TrafficReport) -> str:
        """Render report sections as CSV."""
        output = io.StringIO()
        writer = csv.writer(output)

        for section in report.sections:
            writer.writerow([f"# {section.title}"])
            if section.data:
                headers = list(section.data[0].keys())
                writer.writerow(headers)
                for row in section.data:
                    writer.writerow([row.get(h, "") for h in headers])
            writer.writerow([])

        return output.getvalue()

    def _render_yaml(self, report: TrafficReport) -> str:
        """Render report as YAML-like format (no pyyaml dependency for output)."""
        lines = [f"title: {report.title}"]
        lines.append(f"generated_at: {report.generated_at}")
        lines.append(f"packet_count: {report.packet_count}")
        lines.append(f"duration_seconds: {report.duration_seconds}")
        lines.append("sections:")

        for section in report.sections:
            lines.append(f"  - title: {section.title}")
            lines.append(f"    count: {section.count}")
            if section.summary:
                lines.append(f"    summary: {section.summary}")
            lines.append("    data:")
            for item in section.data:
                parts = [f"{k}: {v}" for k, v in item.items()]
                lines.append(f"      - {{{', '.join(parts)}}}")

        return "\n".join(lines)
