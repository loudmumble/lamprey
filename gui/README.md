# Lamprey Desktop GUI

Cross-platform desktop dashboard for Lamprey built with [Wails v2](https://wails.io/) (Go backend + React/TypeScript frontend).

## Features

- **Full v2 PCAP/PCAPNG Analysis**: Drag-and-drop or file-picker PCAP analysis covering protocol dissection, reassembled TCP & HTTP credential detection, anomalies/beacons, DNS tunneling/DGA/DoH, TLS JA3/JA4 & certificate warnings, IDS signatures, HTTP transactions, bidirectional flows, host enrichment, rollups, and ML anomalies.
- **Live Interface Sniffing**: Real-time packet capture with live dissection, windowed TCP reassembly, IDS/credential/DNS/anomaly alerts, and search filtering.
- **IDS Rule Manager**: Inspect built-in signatures, add/remove custom rules, or import `.yaml`/`.json`/`.rules`/`.suricata` rule files at runtime.
- **Report Export**: Export analyzed captures as HTML, JSON, SARIF, CSV, YAML, or Markdown.

## Development & Building

```bash
# Run Go backend tests
cd gui
go vet ./...
go test -race ./...

# Live development (requires Wails CLI & Node.js)
wails dev

# Production desktop build
wails build
```
