# CLAUDE.md — Lamprey

## Overview
Real-time network traffic analysis and IDS. Sniffs live interfaces or parses PCAP files to identify protocols, detect credential leaks, profile hosts, and flag statistical anomalies using a high-performance pure-Go signature engine with no libpcap dependency.

## Tech Stack
- Go 1.24.2
- cobra (CLI)
- gorilla/websocket (WebSocket streaming server)
- gopkg.in/yaml.v3 (YAML output)
- google/gopacket v1.1.19 (live capture)
- Custom JSON-RPC 2.0 over stdio (MCP server)
- CGO_ENABLED=0, no libpcap required for PCAP analysis
- Module: `github.com/loudmumble/lamprey`

## Build Commands
```bash
make build-local    # Build for current platform → build/lamprey
make build          # Cross-compile (linux/amd64, darwin/amd64, windows/amd64)
make test           # Run all tests (171 tests)
make test-short     # Short output test run
./install.sh        # Auto-detect OS, build only
./install.sh --install  # Build + copy to /usr/local/bin/
```

## Project Structure
```
cmd/lamprey/cmd/
  root.go           Cobra root command, version
  analyze.go        Full PCAP analysis + report
  detect.go         Credential-focused scan
  hosts.go          Host discovery and profiling
  stream.go         WebSocket streaming server
  serve.go          MCP server (stdio JSON-RPC)
internal/
  config/           LampreyConfig struct, OutputFormat enum
  capture/          Pure-Go PCAP parser (no libpcap)
  dissector/        Protocol ID by port map + payload signatures
  detector/         Credential detection via regex patterns
  anomaly/          Statistical anomaly detection, per-flow baselines
  target/           Host profiling (services, OS hints, peers)
  reporter/         Report assembly (JSON, Markdown, CSV, YAML)
  stream/           WebSocket streaming server
  mcp/              MCP tool definitions (lamprey_analyze, lamprey_credentials, lamprey_hosts, lamprey_report)
pkg/                Shared packages
main.go             Entry point
smithery.yaml       MCP server config
test.pcap           Test PCAP fixture
```

## CLI Reference
```bash
lamprey analyze traffic.pcap               # Full analysis (JSON by default)
lamprey analyze traffic.pcap --format table
lamprey detect traffic.pcap                # Credential scan only
lamprey hosts traffic.pcap                 # Host discovery
lamprey stream                             # WebSocket server at localhost:8765
lamprey stream --host 0.0.0.0 --port 9000
lamprey serve                              # MCP server (stdio transport)
```

## MCP Tools
`lamprey_analyze`, `lamprey_credentials`, `lamprey_hosts`, `lamprey_report` — all require `pcap_file` parameter.

## Hard Rules
- GitLab only — no GitHub
- No libpcap dependency in PCAP analysis path — pure-Go parser only
- 171 tests must stay green — `make test` before committing
- `CGO_ENABLED=0` for all builds
- WebSocket server binds to `127.0.0.1` by default — non-localhost requires explicit `--host` flag
