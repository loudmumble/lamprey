"""MCP server for Lamprey — Real-time network traffic analysis companion.

Exposes analyze, credentials, and hosts commands as MCP tools.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from mcp.server import Server
from mcp.server.stdio import stdio_server
import mcp.types as types

from lamprey.capture import PacketCapture
from lamprey.config import LampreyConfig, OutputFormat
from lamprey.detector import CredentialDetector
from lamprey.dissector import ProtocolDissector
from lamprey.anomaly import AnomalyDetector
from lamprey.target import TargetIdentifier
from lamprey.reporter import TrafficReporter

server = Server("lamprey")


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="analyze",
            description="Analyze a PCAP file for protocols, credentials, and anomalies. Produces a full traffic analysis report.",
            inputSchema={
                "type": "object",
                "properties": {
                    "pcap_file": {
                        "type": "string",
                        "description": "Path to the PCAP file to analyze.",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["json", "table", "csv", "yaml"],
                        "description": "Output format for the report.",
                        "default": "json",
                    },
                    "credentials": {
                        "type": "boolean",
                        "description": "Scan for credentials in traffic.",
                        "default": True,
                    },
                    "anomalies": {
                        "type": "boolean",
                        "description": "Detect traffic anomalies.",
                        "default": True,
                    },
                },
                "required": ["pcap_file"],
            },
        ),
        types.Tool(
            name="credentials",
            description="Scan a PCAP file specifically for credential leaks (passwords, tokens, API keys).",
            inputSchema={
                "type": "object",
                "properties": {
                    "pcap_file": {
                        "type": "string",
                        "description": "Path to the PCAP file to scan.",
                    },
                    "redact": {
                        "type": "boolean",
                        "description": "Redact matched credential values in output.",
                        "default": True,
                    },
                },
                "required": ["pcap_file"],
            },
        ),
        types.Tool(
            name="hosts",
            description="Discover and profile hosts from a PCAP file, including OS hints, open ports, and services.",
            inputSchema={
                "type": "object",
                "properties": {
                    "pcap_file": {
                        "type": "string",
                        "description": "Path to the PCAP file to analyze.",
                    },
                },
                "required": ["pcap_file"],
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
    if name == "analyze":
        result = await asyncio.to_thread(_run_analyze, arguments)
        return [types.TextContent(type="text", text=json.dumps(result, indent=2))]

    elif name == "credentials":
        result = await asyncio.to_thread(_run_credentials, arguments)
        return [types.TextContent(type="text", text=json.dumps(result, indent=2))]

    elif name == "hosts":
        result = await asyncio.to_thread(_run_hosts, arguments)
        return [types.TextContent(type="text", text=json.dumps(result, indent=2))]

    raise ValueError(f"Unknown tool: {name}")


def _run_analyze(arguments: dict) -> dict:
    pcap_path = Path(arguments["pcap_file"])
    if not pcap_path.exists():
        return {"error": f"PCAP file not found: {pcap_path}"}

    fmt = arguments.get("format", "json")
    config = LampreyConfig()
    config.pcap_path = pcap_path
    config.output_format = OutputFormat(fmt)

    capture = PacketCapture()
    packets = capture.load_pcap(pcap_path)

    # Protocol dissection
    dissector = ProtocolDissector()
    dissections = dissector.dissect_many(packets)

    # Credential detection
    cred_findings = []
    if arguments.get("credentials", True):
        detector = CredentialDetector()
        cred_findings = detector.scan_many(packets)

    # Anomaly detection
    anomaly_findings = []
    if arguments.get("anomalies", True):
        ad = AnomalyDetector(threshold=config.anomaly_threshold)
        anomaly_findings = ad.analyze_many(packets)

    # Target identification
    ti = TargetIdentifier()
    ti.process_many(packets)
    hosts = ti.get_all_hosts()

    # Build report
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

    return {
        "status": "completed",
        "packet_count": len(packets),
        "duration_seconds": round(duration, 2),
        "protocols_found": len(dissections),
        "credentials_found": len(cred_findings),
        "anomalies_found": len(anomaly_findings),
        "hosts_discovered": len(hosts),
        "report": reporter.render(report),
    }


def _run_credentials(arguments: dict) -> dict:
    pcap_path = Path(arguments["pcap_file"])
    if not pcap_path.exists():
        return {"error": f"PCAP file not found: {pcap_path}"}

    redact = arguments.get("redact", True)
    capture = PacketCapture()
    packets = capture.load_pcap(pcap_path)

    detector = CredentialDetector(redact=redact)
    findings = detector.scan_many(packets)

    if not findings:
        return {"status": "clean", "credentials": [], "total": 0}

    return {
        "status": "found",
        "credentials": [f.summary() for f in findings],
        "total": len(findings),
    }


def _run_hosts(arguments: dict) -> dict:
    pcap_path = Path(arguments["pcap_file"])
    if not pcap_path.exists():
        return {"error": f"PCAP file not found: {pcap_path}"}

    capture = PacketCapture()
    packets = capture.load_pcap(pcap_path)

    ti = TargetIdentifier()
    ti.process_many(packets)
    all_hosts = ti.get_all_hosts()

    if not all_hosts:
        return {"status": "none_found", "hosts": [], "total": 0}

    return {
        "status": "completed",
        "hosts": [
            {
                "ip": h.ip,
                "os_hints": list(h.os_hints),
                "ports": [str(p) for p in sorted(h.services.keys())],
                "total_packets": h.total_packets,
            }
            for h in all_hosts
        ],
        "total": len(all_hosts),
    }


async def main():
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream, write_stream, server.create_initialization_options()
        )


def http_app():
    """Starlette ASGI app for Smithery listing: uvicorn lamprey.mcp_server:app --port 8003"""
    from starlette.applications import Starlette
    from starlette.routing import Route
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

    session_manager = StreamableHTTPSessionManager(
        app=server,
        stateless=True,
        json_response=True,
    )

    async def handle_mcp(scope, receive, send):
        await session_manager.handle_request(scope, receive, send)

    async def health(request):
        from starlette.responses import JSONResponse

        return JSONResponse(
            {"status": "ok", "service": "lamprey-mcp", "transport": "streamable-http"}
        )

    return Starlette(
        routes=[
            Route("/health", health),
            Route("/mcp", handle_mcp, methods=["GET", "POST", "DELETE"]),
        ]
    )


app = http_app()


if __name__ == "__main__":
    import sys

    if "--http" in sys.argv:
        import uvicorn

        port = 8003
        for i, arg in enumerate(sys.argv):
            if arg == "--port" and i + 1 < len(sys.argv):
                port = int(sys.argv[i + 1])
        uvicorn.run(app, host="0.0.0.0", port=port)
    else:
        asyncio.run(main())
