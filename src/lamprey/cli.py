from __future__ import annotations
import logging

logger = logging.getLogger(__name__)
"""Command-line interface for Lamprey.

Provides subcommands for PCAP analysis, live capture configuration,
credential scanning, and report generation.
"""


import signal
from pathlib import Path

import click

from lamprey import __version__
from lamprey.anomaly import AnomalyDetector
from lamprey.capture import PacketCapture
from lamprey.config import LampreyConfig, OutputFormat
from lamprey.detector import CredentialDetector
from lamprey.dissector import ProtocolDissector
from lamprey.reporter import TrafficReporter
from lamprey.server import StreamServer
from lamprey.target import TargetIdentifier


@click.group()
@click.version_option(version=__version__, prog_name="lamprey")
@click.pass_context
def main(ctx: click.Context) -> None:
    """Lamprey -- Real-time network traffic analysis companion."""
    ctx.ensure_object(dict)
    ctx.obj["config"] = LampreyConfig()


@main.command()
@click.argument("pcap_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "table", "csv", "yaml"]),
    default="json",
)
@click.option(
    "--credentials/--no-credentials", default=True, help="Scan for credentials"
)
@click.option("--anomalies/--no-anomalies", default=True, help="Detect anomalies")
@click.pass_context
def analyze(
    ctx: click.Context, pcap_file: Path, fmt: str, credentials: bool, anomalies: bool
) -> None:
    """Analyze a PCAP file for protocols, credentials, and anomalies."""
    config = ctx.obj["config"]
    config.pcap_path = pcap_file
    config.output_format = OutputFormat(fmt)

    capture = PacketCapture()
    packets = capture.load_pcap(pcap_file)

    click.echo(f"Loaded {len(packets)} packets from {pcap_file}")

    # Protocol dissection
    dissector = ProtocolDissector()
    dissections = dissector.dissect_many(packets)

    # Credential detection
    cred_findings = []
    if credentials:
        detector = CredentialDetector()
        cred_findings = detector.scan_many(packets)

    # Anomaly detection
    anomaly_findings = []
    if anomalies:
        ad = AnomalyDetector(threshold=config.anomaly_threshold)
        anomaly_findings = ad.analyze_many(packets)

    # Target identification
    ti = TargetIdentifier()
    ti.process_many(packets)
    hosts = ti.get_all_hosts()

    # Generate report
    reporter = TrafficReporter(output_format=config.output_format)
    duration = 0.0
    if packets:
        duration = packets[-1].timestamp - packets[0].timestamp

    report = reporter.build_report(
        dissections=dissections,
        credentials=cred_findings if cred_findings else None,
        anomalies=anomaly_findings if anomaly_findings else None,
        hosts=hosts if hosts else None,
        packet_count=len(packets),
        duration=duration,
    )
    click.echo(reporter.render(report))


@main.command()
@click.argument("pcap_file", type=click.Path(exists=True, path_type=Path))
@click.option("--redact/--no-redact", default=True, help="Redact matched values")
@click.pass_context
def credentials(ctx: click.Context, pcap_file: Path, redact: bool) -> None:
    """Scan a PCAP file specifically for credential leaks."""
    capture = PacketCapture()
    packets = capture.load_pcap(pcap_file)

    detector = CredentialDetector(redact=redact)
    findings = detector.scan_many(packets)

    if not findings:
        click.echo("No credentials detected.")
        return

    click.echo(f"Found {len(findings)} credential(s):")
    for f in findings:
        s = f.summary()
        click.echo(
            f"  [{s['severity']}] {s['type']}: {s['value_hint']} ({s['src']} -> {s['dst']})"
        )


@main.command()
@click.argument("pcap_file", type=click.Path(exists=True, path_type=Path))
@click.pass_context
def hosts(ctx: click.Context, pcap_file: Path) -> None:
    """Discover and profile hosts from a PCAP file."""
    capture = PacketCapture()
    packets = capture.load_pcap(pcap_file)

    ti = TargetIdentifier()
    ti.process_many(packets)

    all_hosts = ti.get_all_hosts()
    if not all_hosts:
        click.echo("No hosts discovered.")
        return

    click.echo(f"Discovered {len(all_hosts)} host(s):")
    for h in all_hosts:
        ports = [str(p) for p in sorted(h.services.keys())]
        click.echo(
            f"  {h.ip} | OS: {', '.join(h.os_hints) or '?'} | Ports: {', '.join(ports) or 'none'} | Packets: {h.total_packets}"
        )


@main.command()
@click.option("--host", default="127.0.0.1", help="WebSocket bind host")
@click.option("--port", default=8765, type=int, help="WebSocket bind port")
@click.pass_context
def serve(ctx: click.Context, host: str, port: int) -> None:
    """Start the real-time streaming server."""
    server = StreamServer(host=host, port=port)
    info = server.start()
    click.echo(f"Streaming server started on ws://{info['host']}:{info['port']}")
    click.echo("Use Ctrl+C to stop.")

    def _shutdown(signum: int, frame: object) -> None:
        click.echo("\nShutting down...")
        server.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        signal.pause()
    except AttributeError:
        import time

        while server._running:
            time.sleep(1)


if __name__ == "__main__":
    main()



