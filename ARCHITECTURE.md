# Lamprey Architecture

Lamprey is a high-performance network analysis engine and IDS written in pure Go.

## Design Philosophy

1. **Zero Dependencies**: Pure-Go PCAP parsing and protocol dissection (no libpcap/CGO).
2. **Real-Time Analysis**: Streaming architecture for live interface monitoring.
3. **Multi-Modal**: Supports CLI, WebSocket streaming, and MCP (Model Context Protocol).
4. **Statistical Intelligence**: Uses per-flow baselining to detect timing and volume anomalies.

## Core Modules

### 1. Capture Engine (`pkg/capture`)
- Parses both classic PCAP and PCAPNG global/packet headers.
- Implements Ethernet, IPv4, IPv6 (with extension-header chain), TCP, and UDP dissection.
- Supports little-endian, big-endian, and nanosecond-resolution timestamps.
- Streaming loader (`StreamPackets`) keeps memory bounded on large captures.
- Live capture via raw AF_PACKET socket on Linux (pure Go, build-tagged).

### 2. Signature Engine (`pkg/detector` + `pkg/scanner`)
- `detector`: regex matching for sensitive data (API keys, passwords, private keys,
  JWTs, NTLM, provider tokens) with validators and entropy gating to cut false positives.
- `scanner`: Aho-Corasick multi-pattern IDS engine matching all signatures in a single
  linear pass; rules from YAML/JSON files or a Suricata-subset importer.
- Redaction logic for safe reporting.

### 3. Protocol Dissector (`pkg/dissector`)
- Port-based identification with confidence scoring.
- Payload-based signature identification (e.g., SSH banners, HTTP methods).
- Extensible protocol definition map.

### 4. Anomaly Detector (`pkg/anomaly`)
- Tracks running mean and variance for packet sizes and inter-arrival times.
- Flags deviations (Z-score analysis).
- Detects port scans and unusual outbound connections.

### 5. Host Profiler (`pkg/target`)
- Aggregates per-IP state (services, OS hints, MAC addresses).
- Builds peer-to-peer communication graphs.

### 6. Streaming & IPC (`pkg/stream` & `pkg/mcp`)
- **WebSocket**: Real-time JSON broadcast of analysis events.
- **MCP**: Standardized tool interface for AI agents.

## Data Flow

1. **Ingress**: Packets arrive via PCAP/PCAPNG file or a live interface (Linux AF_PACKET).
2. **Parsing**: `capture` extracts layer 2-4 headers and payload.
3. **Dissection**: `dissector` identifies the application protocol.
4. **Inspection**: `detector` scans for secrets; `anomaly` updates flow stats.
5. **Synthesis**: `target` updates the host profile.
6. **Egress**: Events are broadcast to WebSockets, returned via MCP, or written to a report.
