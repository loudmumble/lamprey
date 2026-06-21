# CLAUDE.md — Lamprey

## Verification Protocol
When I say 'verify' or 'run a loop', systematically: 1) Build the project first, 2) Test each feature end-to-end, 3) Only claim 'done' after actual verification with evidence. NEVER claim something works without running it.

## Environment
- Primary language: Go. Ensure `go` is on PATH before starting work.
- Always check for existing tokens/credentials in environment variables before asking the user.
- Build ALL targets in Makefile, not a subset.

## Communication Rules
- Do NOT speculate about causes (VPN, routing, etc.) — investigate actual code first.
- Do NOT add licenses, co-author attributions, or other metadata without explicit permission.
- When asked to make a simple change, make the change immediately. Do not explore the codebase first.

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
make test           # Run all tests (308 tests)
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
pkg/
  config/           LampreyConfig struct, OutputFormat enum
  capture/          Pure-Go PCAP parser (no libpcap)
  dissector/        Protocol ID by port map + payload signatures
  detector/         Credential detection via regex patterns
  anomaly/          Statistical anomaly detection, per-flow baselines
  target/           Host profiling (services, OS hints, peers)
  reassembly/       TCP stream reassembly (ordered, deduplicated byte streams)
  dns/              DNS parsing + tunneling/DGA detection
  tls/              TLS ClientHello/ServerHello parsing, JA3/JA4 fingerprints
  scanner/          Aho-Corasick IDS engine (rule files + Suricata subset)
  filter/           tcpdump-style packet filter language (pure Go)
  flow/             Bidirectional flow/conversation accounting
  oui/              MAC OUI vendor lookup
  fingerprint/      p0f-style passive OS fingerprinting
  geoip/            CSV-based GeoIP/ASN enrichment (optional)
  ioc/              Local IOC (IP/domain/hash) matching
  httpx/            HTTP/1.x parser (chunked + gzip/deflate decode, transactions)
  tlsdecrypt/       TLS 1.3/1.2 decryption from an NSS key-log (SSLKEYLOGFILE)
  probe/            Active recon (TCP connect scan, banners, CIDR discovery)
  mlanomaly/        Isolation Forest (unsupervised ML anomaly detection)
  pipeline/         Generic order-preserving concurrent worker pool
  alert/            Alert formatters (CEF/LEEF/syslog/JSONL) + file/webhook sinks
  carve/            HTTP artifact extraction (opt-in)
  store/            Append-only JSONL session persistence
  reporter/         Report assembly (JSON, Markdown, CSV, YAML, SARIF, HTML)
  stream/           WebSocket streaming server
  mcp/              MCP tool definitions (lamprey_analyze, lamprey_credentials, lamprey_hosts, lamprey_report)
gui/                Wails desktop GUI (live sniffing dashboard)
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
`lamprey_analyze`, `lamprey_credentials`, `lamprey_hosts`, `lamprey_report`, `lamprey_dns`, `lamprey_tls`, `lamprey_scan`, `lamprey_flows` — all require `pcap_file` (`lamprey_scan` also accepts `rules_file`).

## Hard Rules
- GitLab only — no GitHub
- No libpcap dependency in PCAP analysis path — pure-Go parser only
- All tests must stay green (308 and growing) — `make test` before committing
- `CGO_ENABLED=0` for all builds
- WebSocket server binds to `127.0.0.1` by default — non-localhost requires explicit `--host` flag
