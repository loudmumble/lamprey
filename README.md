# Lamprey

Real-time network traffic analysis companion. Lamprey parses PCAP files and live captures to identify protocols, detect credential leaks, profile hosts, and flag statistical anomalies. It ships as a CLI tool, a Python library, and an MCP server.

Part of the 11-tool AI Attack Suite. Feeds traffic analysis to Sentinel for host correlation and Aegis for behavioral detection.

---

## Features

- **PCAP analysis** -- load and parse `.pcap` files with a pure-Python parser (no scapy required for offline work)
- **Protocol dissection** -- identifies HTTP, HTTPS, SSH, FTP, SMTP, IMAP, POP3, Telnet, MySQL, PostgreSQL, and Redis by port mapping and payload signature matching
- **Credential detection** -- scans cleartext payloads for passwords, Bearer tokens, Basic auth, API keys, session cookies, AWS access keys, private key headers, database URIs, and generic secrets
- **Anomaly detection** -- statistical baseline tracking per flow; flags volume spikes, port scans, unusual ports, payload size deviations, and timing anomalies
- **Host profiling** -- builds per-IP profiles with open ports, OS hints (from TTL), MAC addresses, peer relationships, and packet counts
- **Report generation** -- outputs in JSON, Markdown table, CSV, or YAML
- **WebSocket streaming server** -- broadcasts analysis events to connected clients in real time
- **MCP server** -- exposes `analyze`, `credentials`, and `hosts` as MCP tools for AI agent integration
- **Live capture** -- optional scapy-backed live capture on any network interface (requires `lamprey[live]`)
- **Standalone binary** -- buildable as a single-file executable via PyInstaller

---

## Installation

**Prerequisites:** Python 3.10 or later.

```bash
# Clone and install in editable mode
git clone <repo-url>
cd lamprey
pip install -e .
```

**With live capture support** (requires scapy):

```bash
pip install -e ".[live]"
```

**Development dependencies** (pytest):

```bash
pip install -e ".[dev]"
```

**Build a standalone binary:**

```bash
make build
# Output: build/lamprey
```

---

## Quick Start

Analyze a PCAP file and get a JSON report:

```bash
lamprey analyze traffic.pcap
```

Scan for credential leaks only:

```bash
lamprey credentials traffic.pcap
```

Discover hosts in a capture:

```bash
lamprey hosts traffic.pcap
```

Start the real-time WebSocket streaming server:

```bash
lamprey serve
```

---

## CLI Reference

All commands are subcommands of `lamprey`. Run `lamprey --help` or `lamprey <command> --help` for inline help.

### `lamprey analyze`

Analyze a PCAP file for protocols, credentials, and anomalies. Produces a full traffic report.

```
lamprey analyze [OPTIONS] PCAP_FILE
```

| Option | Default | Description |
|--------|---------|-------------|
| `--format [json\|table\|csv\|yaml]` | `json` | Output format for the report |
| `--credentials / --no-credentials` | enabled | Scan payloads for credential leaks |
| `--anomalies / --no-anomalies` | enabled | Run statistical anomaly detection |

**Examples:**

```bash
# Full analysis, JSON output
lamprey analyze capture.pcap

# Markdown table output, skip anomaly detection
lamprey analyze capture.pcap --format table --no-anomalies

# CSV output, credentials only
lamprey analyze capture.pcap --format csv --no-anomalies

# YAML output
lamprey analyze capture.pcap --format yaml
```

---

### `lamprey credentials`

Focused credential scan. Prints each finding with severity, type, a redacted value hint, and the source/destination.

```
lamprey credentials [OPTIONS] PCAP_FILE
```

| Option | Default | Description |
|--------|---------|-------------|
| `--redact / --no-redact` | enabled | Redact matched values in output (keeps first 4 chars) |

**Examples:**

```bash
# Scan with redaction (default)
lamprey credentials capture.pcap

# Show full matched values (use with caution)
lamprey credentials capture.pcap --no-redact
```

**Detected credential types:**

| Type | Severity | Pattern |
|------|----------|---------|
| `password` | CRITICAL | `password=`, `passwd=`, `pwd=` in form data |
| `basic_auth` | CRITICAL | `Authorization: Basic <base64>` |
| `aws_key` | CRITICAL | `AKIA` + 16 uppercase alphanumeric chars |
| `private_key` | CRITICAL | `-----BEGIN [RSA] PRIVATE KEY-----` |
| `database_uri` | CRITICAL | `postgres://`, `mysql://`, `mongodb://` with credentials |
| `api_key` | HIGH | `api_key=`, `apikey=` with 8+ char value |
| `bearer_token` | HIGH | `Authorization: Bearer <token>` |
| `cookie_session` | MEDIUM | `session=`, `sid=`, `token=`, `auth=` in Cookie headers |
| `generic_secret` | MEDIUM | `secret=`, `token=`, `access_token=` with 8+ char value |

---

### `lamprey hosts`

Discover and profile all hosts observed in a PCAP. Prints IP, OS guess, open ports, and packet count.

```
lamprey hosts PCAP_FILE
```

No additional options. OS hints are derived from IP TTL values:

| TTL range | OS guess |
|-----------|----------|
| 33-64 | Linux/Unix |
| 65-128 | Windows |
| 129-255 | Solaris/AIX |

---

### `lamprey serve`

Start the WebSocket streaming server. Clients connect and receive broadcast events as JSON.

```
lamprey serve [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--host TEXT` | `127.0.0.1` | Bind address for the WebSocket server |
| `--port INTEGER` | `8765` | Bind port |

**Examples:**

```bash
# Default (localhost only)
lamprey serve

# Listen on all interfaces
lamprey serve --host 0.0.0.0 --port 9000
```

Stop with `Ctrl+C` or `SIGTERM`.

---

### Global options

| Option | Description |
|--------|-------------|
| `--version` | Print version and exit |
| `--help` | Show help |

---

## Configuration

Lamprey uses `LampreyConfig` (Pydantic model) for all runtime settings. There is no config file by default; settings are passed via CLI flags or set programmatically when using the Python API.

**Available configuration fields:**

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `interface` | str | `eth0` | Network interface for live capture |
| `bpf_filter` | str | `""` | BPF filter expression (e.g. `tcp port 80`) |
| `output_format` | OutputFormat | `json` | Report output format |
| `pcap_path` | Path or None | `None` | Path to PCAP file (None = live mode) |
| `max_packets` | int | `10000` | Max packets to capture or analyze |
| `anomaly_threshold` | float | `2.0` | Standard deviation multiplier for anomaly flagging |
| `credential_scan` | bool | `True` | Enable credential detection |
| `ws_host` | str | `127.0.0.1` | WebSocket server bind host |
| `ws_port` | int | `8765` | WebSocket server bind port |

**Environment variable (MCP/Smithery):**

| Variable | Description |
|----------|-------------|
| `LAMPREY_OUTPUT_DIR` | Directory for analysis reports when running as an MCP server |

---

## Architecture

```
src/lamprey/
  __init__.py       -- Package version and public API exports
  cli.py            -- Click CLI: analyze, credentials, hosts, serve commands
  config.py         -- LampreyConfig (Pydantic), OutputFormat enum
  capture.py        -- PCAP parser, Ethernet/IP/TCP header structs, live capture via scapy
  dissector.py      -- Protocol identification by port map and payload signatures
  detector.py       -- Credential and sensitive data detection via regex patterns
  anomaly.py        -- Statistical anomaly detection with per-flow baselines
  target.py         -- Host profiling: services, OS hints, peer tracking
  reporter.py       -- Report assembly and rendering (JSON, Markdown, CSV, YAML)
  server.py         -- WebSocket streaming server (asyncio + websockets)
  mcp_server.py     -- MCP server exposing analyze/credentials/hosts as tools
```

### Module responsibilities

**`capture.py`**
Pure-Python PCAP file parser. Reads the global header, iterates packet records, and parses Ethernet, IPv4, and TCP headers into typed dataclasses (`EthernetFrame`, `IPHeader`, `TCPHeader`, `ParsedPacket`). Supports little-endian, big-endian, and nanosecond-resolution PCAP formats. Live capture is handled by `PacketCapture.attach_interface()`, which wraps scapy's `sniff()` when the `lamprey[live]` extra is installed.

**`dissector.py`**
`ProtocolDissector` identifies application-layer protocols using two strategies: well-known port mapping (e.g. port 443 = HTTPS) and payload signature matching (e.g. `SSH-2.0` banner = SSH with 0.99 confidence). Signature matching takes priority by default. Returns `DissectionResult` with protocol, confidence score, detection method, and metadata.

**`detector.py`**
`CredentialDetector` scans raw payload bytes against a library of compiled regex patterns. Each match produces a `CredentialFinding` with type, severity, redacted value hint, and source/destination coordinates. Redaction keeps the first 4 characters and masks the rest.

**`anomaly.py`**
`AnomalyDetector` maintains per-flow running statistics (mean, variance, stddev) for payload size and inter-packet timing. Flags deviations beyond a configurable standard deviation threshold. Also detects new connections, unusual destination ports (above 1024 and not in the common port set), and port scans (source IP contacting more than 20 distinct ports).

**`target.py`**
`TargetIdentifier` builds `HostProfile` objects for every IP seen in traffic. Tracks open ports as `ServiceInfo` records, infers OS family from TTL, records MAC addresses from Ethernet headers, and maintains a peer set of communicating IPs.

**`reporter.py`**
`TrafficReporter` assembles results from all modules into a `TrafficReport` and renders it to the configured format. The `table` format produces Markdown with section headers and pipe tables.

**`server.py`**
`StreamServer` runs a real asyncio WebSocket server in a background thread. Supports client subscription filtering. `broadcast()` is thread-safe and delivers messages to all connected WebSocket clients.

**`mcp_server.py`**
Exposes three MCP tools (`analyze`, `credentials`, `hosts`) over stdio transport. Also provides a Starlette ASGI app (`app`) for HTTP transport, compatible with Smithery. The HTTP app exposes `/health` and `/mcp` endpoints.

---

## MCP Server

Lamprey can run as an MCP server, making its analysis tools available to AI agents and MCP-compatible clients.

### stdio transport (default)

```bash
python -m lamprey.mcp_server
```

### HTTP transport (Smithery / uvicorn)

```bash
uvicorn lamprey.mcp_server:app --host 0.0.0.0 --port 8003
```

**Endpoints:**

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Health check, returns `{"status": "ok"}` |
| GET, POST, DELETE | `/mcp` | MCP streamable HTTP endpoint |

### MCP tools

**`analyze`**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `pcap_file` | string | yes | | Path to PCAP file |
| `format` | string | no | `json` | Output format: `json`, `table`, `csv`, `yaml` |
| `credentials` | boolean | no | `true` | Scan for credentials |
| `anomalies` | boolean | no | `true` | Detect anomalies |

**`credentials`**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `pcap_file` | string | yes | | Path to PCAP file |
| `redact` | boolean | no | `true` | Redact matched values |

**`hosts`**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `pcap_file` | string | yes | | Path to PCAP file |

### Smithery configuration

`smithery.yaml` defines the stdio start command. The optional `outputDir` config value is passed as `LAMPREY_OUTPUT_DIR`.

```yaml
startCommand:
  type: stdio
  configSchema:
    type: object
    properties:
      outputDir:
        type: string
        description: "Directory for analysis reports and output"
  exampleConfig:
    outputDir: "./lamprey-data"
```

---

## WebSocket Message Format

All messages broadcast by `StreamServer` follow this JSON schema:

```json
{
  "event": "<event_type>",
  "data": { ... },
  "timestamp": 1234567890.123
}
```

Clients with no active subscriptions receive all events. Clients can subscribe to specific event types to filter the stream.

---

## Python API

```python
from pathlib import Path
from lamprey.capture import PacketCapture
from lamprey.dissector import ProtocolDissector
from lamprey.detector import CredentialDetector
from lamprey.anomaly import AnomalyDetector
from lamprey.target import TargetIdentifier
from lamprey.reporter import TrafficReporter
from lamprey.config import OutputFormat

# Load a PCAP
capture = PacketCapture()
packets = capture.load_pcap(Path("traffic.pcap"))

# Dissect protocols
dissector = ProtocolDissector()
dissections = dissector.dissect_many(packets)

# Scan for credentials
detector = CredentialDetector(redact=True)
findings = detector.scan_many(packets)

# Detect anomalies (threshold = 2.0 std deviations)
ad = AnomalyDetector(threshold=2.0)
anomalies = ad.analyze_many(packets)

# Profile hosts
ti = TargetIdentifier()
ti.process_many(packets)
hosts = ti.get_all_hosts()

# Build and render a report
reporter = TrafficReporter(output_format=OutputFormat.JSON)
duration = packets[-1].timestamp - packets[0].timestamp if packets else 0.0
report = reporter.build_report(
    dissections=dissections,
    credentials=findings or None,
    anomalies=anomalies or None,
    hosts=hosts or None,
    packet_count=len(packets),
    duration=duration,
)
print(reporter.render(report))
```

**Live capture** (requires `pip install lamprey[live]`):

```python
capture = PacketCapture()
result = capture.attach_interface(
    interface="eth0",
    bpf_filter="tcp port 80",
    packet_limit=100,
    timeout=30,
)
print(f"Captured {result['packets_captured']} packets")
```

---

## Testing

```bash
# Run the full test suite
make test

# Or directly with pytest
python3 -m pytest tests/ -q
```

136 tests cover all modules: config, capture (PCAP parsing, header parsing, live capture), protocol dissection, credential detection, anomaly detection, host profiling, report generation, WebSocket server, and the CLI commands.

```bash
# Verbose output
python3 -m pytest tests/ -v

# Run a specific test class
python3 -m pytest tests/test_alpha.py::TestCredentialDetector -v
```

---

## Tech Stack

| Component | Library / Tool |
|-----------|---------------|
| CLI | Click 8+ |
| Configuration | Pydantic 2+ |
| PCAP parsing | Pure Python (stdlib `struct`) |
| Live capture | scapy 2.5+ (optional, `lamprey[live]`) |
| YAML output | PyYAML 6+ |
| WebSocket server | websockets 13+ |
| MCP server | mcp 1+ |
| HTTP transport | Starlette + uvicorn (optional) |
| Binary build | PyInstaller |
| Tests | pytest 8+, pytest-asyncio 0.23+ |
| Python | 3.10+ |
