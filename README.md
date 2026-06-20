# Lamprey

Real-time network traffic analysis and Intrusion Detection System (IDS). Lamprey sniffs live interfaces or parses PCAP files to identify protocols, detect credential leaks, profile hosts, and flag statistical anomalies using a high-performance pure-Go signature engine.

> **Version 0.5.0-RC** -- Release Candidate with Live IDS capabilities.

---

## Features

- **Live Interface Sniffing** -- Bind to any network interface for real-time traffic monitoring (no libpcap required). Linux-only (raw AF_PACKET socket); file analysis works on all platforms.
- **IDS Signature Scanner** -- Aho-Corasick multi-pattern engine; built-in signatures plus YAML/JSON rule files and a Suricata-subset importer. Exposed via `lamprey scan` and `analyze --ids`.
- **DNS analysis** -- parses DNS over UDP/TCP and flags tunneling and DGA domains via entropy heuristics.
- **TLS fingerprinting** -- extracts SNI/ALPN/versions and computes JA3 and JA4 fingerprints from the clear-text handshake (no decryption).
- **Credential detection v2** -- passwords, API keys, private keys, JWTs, NTLM, and provider tokens (GitHub/Slack/Google/Stripe) with validators and entropy gating.
- **Premium Wails GUI** -- Glassmorphism dashboard with real-time packet visualization and security alerts.
- **PCAP & PCAPNG analysis** -- load and parse both classic `.pcap` (little/big-endian, microsecond and nanosecond) and `.pcapng` files with a pure-Go parser. Streaming loader keeps memory bounded on large captures.
- **IPv4, IPv6, TCP & UDP** -- full layer 2-4 parsing including IPv6 extension-header chains and UDP payloads.
- **TCP stream reassembly** -- `analyze --reassemble` reconstructs ordered streams so credentials/signatures split across packets are caught.
- **Protocol dissection** -- identifies 10+ protocols by port and payload signatures.
- **Credential detection** -- scans cleartext payloads for passwords, API keys, and private key headers.
- **Anomaly detection** -- statistical baseline tracking per flow; flags volume spikes and port scans.
- **Host profiling** -- builds per-IP profiles with services, OS hints, and peer tracking.
- **WebSocket & Wails Bindings** -- broadcasts analysis events to connected clients and UI.

---

## Installation

**Quick start** (recommended — auto-detects OS):
```bash
./install.sh              # build only
./install.sh --install    # build + copy to /usr/local/bin/
```

## Manual Build

### Arch Linux

```bash
# 1. Install Go (1.24+)
sudo pacman -S --needed go git base-devel
go version

# 2. Clone and build
git clone <repo-url>
cd lamprey
make build-local    # → build/lamprey  (current platform only)

# 3. Verify
./build/lamprey --version

# 4. Install to PATH (optional)
sudo cp build/lamprey /usr/local/bin/lamprey
```

### Debian / Ubuntu / Kali

```bash
# 1. Install Go (1.24+ required — apt ships an older version on most releases, use snap)
sudo apt install -y snapd git build-essential
sudo snap install go --classic
# Alternatively, download directly: https://go.dev/dl/
go version

# 2. Clone and build
git clone <repo-url>
cd lamprey
make build-local    # → build/lamprey  (current platform only)

# 3. Verify
./build/lamprey --version

# 4. Install to PATH (optional)
sudo cp build/lamprey /usr/local/bin/lamprey
```

Note: `make build` cross-compiles for **all platforms** (linux/amd64, darwin/amd64, windows/amd64) and does **not** produce a local binary. Use `make build-local` when you only need to build and run on the current machine.

---

## Quick Start

Analyze a PCAP file and get a JSON report:

```bash
lamprey analyze traffic.pcap
```

Scan for credential leaks only:

```bash
lamprey detect traffic.pcap
```

Discover hosts in a capture:

```bash
lamprey hosts traffic.pcap
```

Start the real-time WebSocket streaming server:

```bash
lamprey stream
```

Start the MCP server (stdio transport):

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
| `--format string` | `json` | Output format: `json`, `table`, `csv`, `yaml` |
| `--credentials` | `true` | Scan payloads for credential leaks |
| `--anomalies` | `true` | Run statistical anomaly detection |

**Examples:**

```bash
# Full analysis, JSON output
lamprey analyze capture.pcap

# Markdown table output, skip anomaly detection
lamprey analyze capture.pcap --format table --anomalies=false

# CSV output, credentials only
lamprey analyze capture.pcap --format csv --anomalies=false

# YAML output
lamprey analyze capture.pcap --format yaml
```

---

### `lamprey detect`

Focused credential scan. Prints each finding with severity, type, a redacted value hint, and the source/destination.

```
lamprey detect [OPTIONS] PCAP_FILE
```

| Option | Default | Description |
|--------|---------|-------------|
| `--redact` | `true` | Redact matched values in output (keeps first 4 chars) |

**Examples:**

```bash
# Scan with redaction (default)
lamprey detect capture.pcap

# Show full matched values (use with caution)
lamprey detect capture.pcap --redact=false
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

### `lamprey stream`

Start the WebSocket streaming server. Clients connect to `/ws` and receive broadcast events as JSON.

```
lamprey stream [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--host string` | `127.0.0.1` | Bind address for the WebSocket server |
| `--port int` | `8765` | Bind port |

**Examples:**

```bash
# Default (localhost only)
lamprey stream

# Listen on all interfaces
lamprey stream --host 0.0.0.0 --port 9000
```

Stop with `Ctrl+C` or `SIGTERM`.

---

### `lamprey serve`

Start the MCP server using stdio JSON-RPC transport. Reads requests from stdin, writes responses to stdout.

```
lamprey serve
```

No additional options. See the [MCP Server](#mcp-server) section for protocol details.

---

### Global options

| Option | Description |
|--------|-------------|
| `--version` | Print version and exit |
| `--help` | Show help |

---

## Configuration

Lamprey uses `LampreyConfig` (Go struct with yaml/json tags) for all runtime settings. Settings are passed via CLI flags or set programmatically when embedding the library.

**Available configuration fields:**

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `interface` | string | `eth0` | Network interface (reserved for future live capture) |
| `bpf_filter` | string | `""` | BPF filter expression (reserved for future live capture) |
| `output_format` | OutputFormat | `json` | Report output format |
| `pcap_path` | string | `""` | Path to PCAP file |
| `max_packets` | int | `10000` | Max packets to analyze |
| `anomaly_threshold` | float64 | `2.0` | Standard deviation multiplier for anomaly flagging |
| `credential_scan` | bool | `true` | Enable credential detection |
| `ws_host` | string | `127.0.0.1` | WebSocket server bind host |
| `ws_port` | int | `8765` | WebSocket server bind port |

---

## Architecture

```
cmd/lamprey/cmd/
  root.go          -- Cobra root command, version
  analyze.go       -- analyze subcommand: full PCAP analysis + report
  detect.go        -- detect subcommand: credential-focused scan
  hosts.go         -- hosts subcommand: host discovery and profiling
  stream.go        -- stream subcommand: WebSocket streaming server
  serve.go         -- serve subcommand: MCP server (stdio JSON-RPC)

pkg/
  config/          -- LampreyConfig struct, OutputFormat enum
  capture/         -- PCAP parser, Ethernet/IP/TCP header structs
  dissector/       -- Protocol identification by port map and payload signatures
  detector/        -- Credential and sensitive data detection via regex patterns
  anomaly/         -- Statistical anomaly detection with per-flow baselines
  target/          -- Host profiling: services, OS hints, peer tracking
  reassembly/      -- TCP stream reassembly (ordered, deduplicated byte streams)
  dns/             -- DNS message parsing + tunneling/DGA detection
  tls/             -- TLS ClientHello/ServerHello parsing, JA3/JA4 fingerprints
  scanner/         -- Aho-Corasick IDS engine (rule files + Suricata subset)
  reporter/        -- Report assembly and rendering (JSON, Markdown, CSV, YAML)
  stream/          -- WebSocket streaming server (gorilla/websocket)
  mcp/             -- MCP tool definitions and execution logic

gui/               -- Wails desktop GUI (live interface sniffing dashboard)
```

### Module responsibilities

**`capture/`**
Pure-Go PCAP file parser. Reads the global header, iterates packet records, and parses Ethernet, IPv4, and TCP headers into typed structs (`EthernetFrame`, `IPHeader`, `TCPHeader`, `ParsedPacket`). Supports little-endian, big-endian, and nanosecond-resolution PCAP formats. Built with `encoding/binary`, no CGO or libpcap required.

**`dissector/`**
`ProtocolDissector` identifies application-layer protocols using two strategies: well-known port mapping (e.g. port 443 = HTTPS, confidence 0.6) and payload signature matching (e.g. `SSH-2.0` banner = SSH, confidence 0.99). Signature matching takes priority by default. Returns `DissectionResult` with protocol, confidence score, detection method, and metadata.

**`detector/`**
`CredentialDetector` scans raw payload bytes against a library of compiled regex patterns. Each match produces a `CredentialFinding` with type, severity, redacted value hint, and source/destination coordinates. Redaction keeps the first 4 characters and masks the rest.

**`anomaly/`**
`AnomalyDetector` maintains per-flow running statistics (mean, variance, stddev) for payload size and inter-packet timing. Flags deviations beyond a configurable standard deviation threshold. Also detects new connections, unusual destination ports (above 1024 and not in the common port set), and port scans (source IP contacting more than 20 distinct ports). Thread-safe via `sync.Mutex`.

**`target/`**
`TargetIdentifier` builds `HostProfile` objects for every IP seen in traffic. Tracks open ports as `ServiceInfo` records, infers OS family from TTL, records MAC addresses from Ethernet headers, and maintains a peer set of communicating IPs. Thread-safe via `sync.Mutex`.

**`reporter/`**
`TrafficReporter` assembles results from all modules into a `TrafficReport` and renders it to the configured format. The `table` format produces Markdown with section headers and pipe tables.

**`stream/`**
`StreamServer` runs a real WebSocket server using gorilla/websocket in a background goroutine. Supports client subscription filtering. `Broadcast()` is thread-safe and delivers messages to all connected WebSocket clients on the `/ws` endpoint.

**`mcp/`**
Exposes four MCP tools (`lamprey_analyze`, `lamprey_credentials`, `lamprey_hosts`, `lamprey_report`) with `CallTool()` dispatch. The stdio transport is implemented in `cmd/lamprey/cmd/serve.go` as a JSON-RPC 2.0 loop.

---

## MCP Server

Lamprey can run as an MCP server, making its analysis tools available to AI agents and MCP-compatible clients.

### stdio transport

```bash
lamprey serve
```

The server reads JSON-RPC 2.0 requests from stdin and writes responses to stdout. Supported methods: `initialize`, `tools/list`, `tools/call`, `notifications/initialized`.

### MCP tools

**`lamprey_analyze`**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `pcap_file` | string | yes | | Path to PCAP file |
| `format` | string | no | `json` | Output format: `json`, `table`, `csv`, `yaml` |
| `credentials` | boolean | no | `true` | Scan for credentials |
| `anomalies` | boolean | no | `true` | Detect anomalies |

**`lamprey_credentials`**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `pcap_file` | string | yes | | Path to PCAP file |
| `redact` | boolean | no | `true` | Redact matched values |

**`lamprey_hosts`**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `pcap_file` | string | yes | | Path to PCAP file |

**`lamprey_report`**

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `pcap_file` | string | yes | | Path to PCAP file |
| `format` | string | no | `json` | Output format: `json`, `table`, `csv`, `yaml` |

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

## Testing

```bash
# Run the full test suite
make test

# Or directly with go test
go test ./... -v -count=1
```

186 tests cover all modules: config, capture (PCAP/PCAPNG parsing, IPv4/IPv6/TCP/UDP header parsing, streaming loader), TCP stream reassembly, protocol dissection, credential detection, anomaly detection, host profiling, report generation, WebSocket server, MCP tools, and CLI commands.

```bash
# Short output
make test-short

# Run a specific package
go test ./pkg/detector/ -v
```

---

## Tech Stack

| Component | Library / Tool |
|-----------|---------------|
| Language | Go 1.24 |
| CLI | Cobra (spf13/cobra) |
| Configuration | Go structs with yaml/json tags |
| PCAP parsing | Pure Go (`encoding/binary`) |
| YAML output | gopkg.in/yaml.v3 |
| WebSocket server | gorilla/websocket |
| MCP server | Custom JSON-RPC 2.0 over stdio |
| Build | `go build`, `CGO_ENABLED=0` |
| Tests | `go test` (stdlib) |
