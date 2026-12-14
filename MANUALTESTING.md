# Lamprey Manual Testing Guide

The repository does not ship a capture (`*.pcap` is git-ignored). Record one first, for example
`sudo ./build/lamprey sniff eth0 --duration 30s --write test.pcap`, or use any capture of your own
as `test.pcap` below.

## 1. Analysis Testing

Verify that Lamprey can parse a PCAP and identify protocols.

```bash
# Full analysis (JSON)
./build/lamprey analyze test.pcap

# Table output
./build/lamprey analyze test.pcap --format table
```

## 2. Detection Testing

Verify credential leak detection.

```bash
# Scan for secrets with redaction
./build/lamprey detect test.pcap

# Show full values
./build/lamprey detect test.pcap --redact=false
```

## 3. Host Profiling

```bash
# Profile hosts in the capture
./build/lamprey hosts test.pcap
```

## 4. Real-Time Testing

### 4.1 WebSocket Streaming
```bash
# Start the stream server
./build/lamprey stream --port 8765

# In another terminal, connect with a websocket client (e.g. websocat)
websocat ws://127.0.0.1:8765/ws
```

### 4.2 MCP Server
```bash
# Start the MCP server
./build/lamprey serve

# Send an initialize request (JSON-RPC)
# {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}}}
```

## 5. Statistical Anomalies

```bash
# Run analysis with anomaly detection enabled (default)
./build/lamprey analyze test.pcap --anomalies=true
```
