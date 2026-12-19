# Lamprey

Lamprey is a single, dependency-free binary for triaging network captures. Give it a `.pcap`/`.pcapng` (or a live Linux interface) and it reports leaked credentials, exploit attempts, DNS tunneling, scans, ARP spoofing and C2 beaconing, along with hosts, flows and TLS fingerprints. Output is JSON, HTML, SARIF or SIEM formats. It also runs as an MCP server, so an AI assistant can analyse captures directly.

It is written in pure Go: no libpcap, no tshark, no Python. `CGO_ENABLED=0` builds run on Linux, macOS and Windows (live capture is Linux-only).

> **Version 0.5.0-RC.** Release candidate. See [what works and what doesn't](#status-and-limitations) before relying on it.

---

## What it detects, measured

Every release is checked against a labelled corpus of 33 small captures built in code (24 attacks, 9 benign). CI fails if any result regresses. Current results are in **[docs/DETECTION.md](docs/DETECTION.md)**:

- **21 of 24** attack scenarios detected. Detected: FTP, IMAP, SMTP and HTTP logins in cleartext, credentials split across packets, AWS/GitHub tokens, private keys, Log4Shell, Shellshock, path traversal, SQL injection, reverse shells, EICAR, DNS tunneling and DGA, ARP spoofing, ICMP sweeps, port scans and C2 beacons.
- **8 of 9** benign captures produce no alert at severity low or above.
- The misses are deliberate hard cases, kept to show real limits: obfuscated Log4Shell, URL-encoded SQL injection, a beacon with 30% jitter, and a chat heartbeat that looks like a beacon.

These captures are synthetic. They show what each detector covers and where it raises false alarms. They are not a real-world detection rate.

---

## Features

**Capture and parsing**
- PCAP and PCAPNG (both endiannesses, micro/nanosecond timestamps) with a pure-Go streaming parser.
- IPv4, IPv6 (including extension-header chains), TCP, UDP, ICMP and ARP.
- TCP stream reassembly (`--reassemble`) so secrets and signatures split across packets are caught.
- Live capture on Linux through a raw AF_PACKET socket. Common filters compile to in-kernel BPF.

**Detection**
- **Credentials:** passwords (HTTP forms; FTP/POP3 `PASS`; IMAP `LOGIN`; SMTP/IMAP `AUTH PLAIN`), HTTP Basic/Bearer, session cookies, AWS keys, private keys, database URIs, JWTs, NTLM, and GitHub/Slack/Google/Stripe tokens. Values are redacted by default.
- **IDS signatures:** 10 built-in high-confidence signatures, plus YAML/JSON rules and a Suricata subset (`content` with `offset`/`depth`/`distance`/`within`/`nocase`, `pcre`, stateful `flowbits`). This is **not** a Suricata replacement: sticky buffers (`http.uri`, `dns.query`, ...), `flow:`, `byte_test` and `threshold` are not supported yet, so most of the ET Open ruleset will not load.
- **DNS:** tunneling and DGA heuristics, DNS-over-HTTPS by resolver IP or SNI, and IOC matching on resolved addresses.
- **Behaviour:** port scans, ICMP sweeps, ARP spoofing and periodic C2 beaconing. Destination ports of services that poll by design (53, 67, 68, 123, 137, 138, 1900, 5353, 5355) are excluded from beacon detection, so a C2 channel deliberately run on those ports is not reported as a beacon.
- **TLS:** SNI, ALPN, JA3 and JA4 from the cleartext handshake, plus expired, self-signed or weak certificates. TLS 1.2 and 1.3 (AES-GCM) application data can be decrypted from an `SSLKEYLOGFILE` (`lamprey tls-decrypt`).
- **HTTP:** requests and responses, with de-chunked and gzip/deflate-decoded bodies scanned again. Transferred files can be carved out (`--carve`).

**Context** (reported as `info`, so it trips `--fail-on info` but not `--fail-on low` or higher)
- Flows, per-host profiles with services actually answered, MAC vendor, passive OS fingerprint, and GeoIP/ASN (MaxMind `.mmdb` or CSV).
- Statistical per-flow deviations (packet size, volume, timing) and non-standard ports.
- Top talkers, ports and protocols.

**Output and integration**
- Reports in JSON, table, CSV, YAML, SARIF and self-contained HTML. Alerts in JSONL, CEF, LEEF or syslog, to a file or a webhook.
- `--fail-on <severity>` CI gate, plus session history with `history diff`.
- MCP server (stdio) with 8 tools, plus resources and prompts. Also a WebSocket event stream (`lamprey stream`).
- Active recon (`lamprey probe`): TCP connect scan, banner grab and CIDR discovery.

---

## Status and limitations

Be clear about these before deploying Lamprey anywhere that matters.

- **Not a full IDS.** The signature engine covers a subset of Suricata rules (see above). For production network IDS, use Suricata or Zeek. Lamprey is for fast triage, CI gates and AI-assisted analysis.
- **Protocol identification is mostly by port.** Deep parsing exists for HTTP, DNS, TLS and QUIC headers only. SMB, Kerberos, LDAP and RDP are labelled, not parsed.
- **Memory.** `analyze` streams packets and analyses each TCP stream once it has been silent for `--stream-idle` (default 2 minutes of capture time), so memory follows the number of active connections plus the size of the report, not the size of the capture. The trade-off: a signature or secret split across a longer silence on one connection is missed. Set `--stream-idle 0` to keep every stream until the end of the file.
- **Process attribution** (`monitor`, fused `syscalld` build) needs eBPF to be useful. In the `/proc` fallback, short-lived connections are not attributed.
- **Kernel BPF filters** drop IPv6 packets with extension headers and VLAN-tagged frames that the userspace filter would accept (tcpdump has the same limit).
- **Webhook SSRF protection** blocks link-local, metadata and multicast addresses, but allows loopback and RFC1918 by design.

**Experimental (off by default, hidden from `--help`):**
- `analyze --ml`: Isolation Forest flow scoring. Results are capped at severity `low`, and scoring is skipped below 50 flows.
- `--dw-url` / `--dw-token` / `--dw-ca` (Darkwarden): enrols and renews an identity, but does not yet use it for mTLS or denylist checks.
- `--marshald-url` (Marshald): best-effort registration that may not finish before short commands exit.
- **GUI** (`gui/`, Wails): a separate module that needs the frontend built with npm. It isn't covered by CI or the detection corpus.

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
| `--format string` | `json` | Output format: `json`, `table`, `csv`, `yaml`, `sarif`, `html` |
| `--credentials` | `true` | Scan payloads for credential leaks |
| `--anomalies` | `true` | Run statistical anomaly detection |
| `--reassemble` | `false` | Reassemble TCP streams before credential scanning (catches secrets split across packets) |
| `--dns` | `true` | Detect DNS tunneling / DGA domains |
| `--tls` | `true` | Fingerprint TLS handshakes (SNI, JA3, JA4) and inspect certificates |
| `--ids` | `true` | Scan payloads with the IDS signature engine |
| `--rules string` | – | Additional IDS rules file (`.yaml`/`.json`/`.rules`) |
| `--http` | `true` | Extract HTTP transactions; scan de-chunked/decompressed bodies |
| `--flows` | `true` | Build bidirectional flow/conversation records |
| `--rollups` | `true` | Include top-N talkers / ports / protocols summary |
| `--ioc string` | – | Local IOC feed (IPs/domains/hashes) to match |
| `--geoip string` | – | GeoIP database for host enrichment: MaxMind `.mmdb` or CSV (`CIDR,country[,asn]`) |
| `--workers int` | `1` | Concurrent dissection workers (`>1` enables the parallel pipeline) |
| `--filter string` | – | Pre-filter packets (e.g. `"tcp and port 443"`) |
| `--limit int` | `0` | Analyze only the first N packets (0 = all) |
| `--threshold float` | `2.0` | Anomaly detection standard-deviation threshold |
| `--config string` | – | YAML config file seeding defaults for unset flags |
| `-o, --output string` | – | Write the report to a file instead of stdout |
| `--fail-on string` | – | Exit non-zero if any finding is ≥ this severity (`info`/`low`/`medium`/`high`/`critical`). Every finding section carries a severity: anomalies map score ≥0.8 → high, ≥0.5 → medium, else low (new-connection events are `info`); DNS tunneling/DGA → high, DoH → medium; IOC matches → high |
| `--alert-file string` | – | Append findings as alerts to a file |
| `--alert-format string` | `jsonl` | Alert format: `jsonl`, `cef`, `leef`, `syslog` |
| `--alert-webhook string` | – | POST findings as JSON to this webhook URL |
| `--alert-dedup duration` | `0` | Suppress duplicate alerts within this window (`0` = disable) |
| `--stream-idle duration` | `2m` | Analyse a TCP stream once it has been silent this long (capture time). Bounds memory; signatures split across a longer silence are missed. `0` keeps every stream until EOF |
| `--ml` | `false` | Experimental: score flows with an Isolation Forest. Capped at severity `low`; skipped below 50 flows |
| `--carve string` | – | Extract HTTP artifacts into this directory (opt-in) |
| `--save string` | – | Append a session record to a JSONL store |

> Status/diagnostic lines are written to **stderr**, so `stdout` stays clean for piping `json`/`sarif`/`csv` output.

**CI gate example:** `lamprey analyze cap.pcap --format sarif -o out.sarif --fail-on high`

**Examples:**

```bash
# Full analysis, JSON output
lamprey analyze capture.pcap

# Markdown table; reassemble TCP streams for split credentials
lamprey analyze capture.pcap --format table --reassemble

# SARIF for CI ingestion (clean stdout)
lamprey analyze capture.pcap --format sarif > findings.sarif

# Self-contained HTML report
lamprey analyze capture.pcap --format html > report.html

# Add custom IDS rules, enrich with GeoIP + IOC feed
lamprey analyze capture.pcap --rules rules.yaml --geoip geo.csv --ioc iocs.txt

# Emit CEF alerts to a SIEM file and carve HTTP artifacts
lamprey analyze capture.pcap --alert-file alerts.cef --alert-format cef --carve ./artifacts

# Parallel dissection on a large capture
lamprey analyze big.pcap --workers 8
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
| `jwt` | HIGH | `eyJ…` three-segment token (base64url header validated) |
| `ntlm` | HIGH | `NTLMSSP\x00` negotiation marker |
| `github_token` | CRITICAL | `ghp_`/`gho_`/… + 36 chars |
| `slack_token` | CRITICAL | `xoxb-`/`xoxp-`/… |
| `google_api_key` | HIGH | `AIza` + 35 chars |
| `stripe_key` | CRITICAL | `sk_live_` + 24 chars |
| `slack_webhook` | HIGH | `https://hooks.slack.com/services/…` |
| `cookie_session` | MEDIUM | `session=`, `sid=`, `token=`, `auth=` in Cookie headers |
| `generic_secret` | MEDIUM | `secret=`, `token=`, `access_token=` with 8+ char value (entropy-gated) |

---

### `lamprey hosts`

Discover and profile all hosts observed in a PCAP. Prints IP, OS guess, open ports, and packet count.

```
lamprey hosts PCAP_FILE
```

No additional options. A port is listed as open only when the capture shows the host acting as a server on it: it answered a TCP SYN with SYN-ACK, or it exchanged traffic from a non-ephemeral port (below 32768) with a peer using an ephemeral one. Unanswered SYNs, RSTs, and client source ports are not reported as open. OS hints are derived from IP TTL values:

| TTL range | OS guess |
|-----------|----------|
| 33-64 | Linux/Unix |
| 65-128 | Windows |
| 129-255 | Solaris/AIX |

---

### `lamprey scan`

Run the IDS signature engine over a PCAP. Uses built-in signatures plus any rules supplied with `--rules`. Scans reassembled TCP streams and UDP payloads.

```
lamprey scan [OPTIONS] PCAP_FILE
```

| Option | Default | Description |
|--------|---------|-------------|
| `--rules string` | – | IDS rules file (`.yaml`/`.json`/`.rules` — Suricata subset) |
| `--no-default-rules` | `false` | Disable the built-in signatures |

```bash
lamprey scan capture.pcap
lamprey scan capture.pcap --rules custom.rules
```

---

### `lamprey sniff`

Live-capture and analyze traffic on an interface via a pure-Go raw socket (no libpcap). **Linux only**; requires elevated privileges (`CAP_NET_RAW`). File analysis works on all platforms.

```
lamprey sniff [OPTIONS] [INTERFACE]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--list` | `false` | List available interfaces and exit |
| `--filter string` | – | Capture filter, e.g. `"tcp and port 443"` |
| `--write string` | – | Write captured packets to a PCAP file |
| `--count int` | `0` | Stop after N matching packets (0 = unlimited) |
| `--duration duration` | `0` | Stop after this duration, e.g. `30s` |
| `--quiet` | `false` | Suppress per-packet output |
| `--rules string` | – | Additional IDS rules file for the live engine |
| `--suricata string` | – | Advanced Suricata rules file (headers, multi-content, PCRE, flowbits) |
| `--ioc string` | – | Local IOC feed (IPs/domains/JA3/JA4) to match live |
| `--alert-file string` | – | Append live findings as alerts to a file |
| `--alert-format string` | `jsonl` | Alert format: `jsonl`, `cef`, `leef`, `syslog` |
| `--alert-webhook string` | – | POST live findings as JSON to this webhook URL |
| `--alert-dedup duration` | `60s` | Suppress duplicate live alerts within this window (`0` = disable) |
| `--rotate-size string` | – | Rotate `--write` PCAP file at this size (e.g. `100MB`, `1GB`) |
| `--rotate-files int` | `5` | Max rotated PCAP files to retain when `--rotate-size` is set |

`sniff` runs the **full live pipeline** — dissection, windowed TCP stream reassembly (catching split-segment credentials, decoded HTTP bodies, and TLS certificate warnings), IDS signatures, DNS tunneling/DGA, and statistical/ARP/ICMP/C2-beacon anomalies — emitting findings asynchronously to the alert sinks with deduplication and retry.

```bash
lamprey sniff --list
sudo lamprey sniff eth0 --filter "tcp and port 80" --count 100 --write out.pcap
sudo lamprey sniff eth0 --alert-file alerts.cef --alert-format cef
```

The filter language is a readable subset of tcpdump syntax: `tcp`, `udp`, `ip`, `ip6`, `port N`, `src/dst port N`, `host A`, `src/dst host A`, joined with `and`/`or` and negated with `not`.

---

### `lamprey rules`

Inspect and validate IDS signature rule files.

```bash
lamprey rules validate myrules.yaml   # parse and report signature count / errors
lamprey rules list                    # list built-in signatures
lamprey rules list myrules.rules      # built-ins + a Suricata-subset file
```

`scan --suricata file.rules` runs the **advanced** rule engine (multiple contents with
`offset`/`depth`/`distance`/`within`/`nocase`, `pcre`, and stateful `flowbits`, shared by
both directions of a flow as in Suricata).

A `.rules` file passed to `--rules` uses the fast **subset**: the first `content` (with
`nocase`/`offset`/`depth`), `msg`, `sid`, and `priority`; headers, `pcre`, and extra contents are
ignored, and rules gated by `flowbits` (`noalert`/`isset`/`isnotset`) are skipped. Use
`--suricata` when those semantics matter.

---

### `lamprey probe`

Active reconnaissance via TCP connect scanning — no raw sockets, no CGO, cross-platform. **Authorized use only.**

```
lamprey probe TARGET [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--ports string` | common set | Ports to scan, e.g. `"22,80,443,8000-8100"` |
| `--banner` | `false` | Grab service banners from open ports |
| `--discover` | `false` | Treat TARGET as a CIDR; list live hosts |
| `--concurrency int` | `100` | Max concurrent connections |
| `--timeout duration` | `2s` | Per-connection timeout |

```bash
lamprey probe 10.0.0.5 --ports 1-1024 --banner
lamprey probe 192.168.1.0/24 --discover --ports 22,80,443
```

---

### `lamprey tls-decrypt`

Decrypt captured TLS application data using an NSS key-log (set `SSLKEYLOGFILE` when
capturing). Pure Go (TLS 1.3 and TLS 1.2 AES-GCM); lawful inspection of your own traffic.

```
lamprey tls-decrypt PCAP_FILE --keylog keys.log
```

| Option | Default | Description |
|--------|---------|-------------|
| `--keylog string` | – | NSS key-log file (required) |
| `--scan` | `true` | Scan decrypted data for credentials |

```bash
SSLKEYLOGFILE=keys.log curl https://example.com   # (capture separately)
lamprey tls-decrypt capture.pcap --keylog keys.log
```

---

### `lamprey monitor`

Live network detection with **host process attribution** — fuses Lamprey's
wire-level analysis with the `syscalld`
kernel sensor library so each flow is annotated with the owning process
(PID/comm/UID). NDR + endpoint context in one stream.

```
lamprey monitor INTERFACE [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--filter string` | – | Capture filter (kernel BPF when supported) |
| `--rules string` | – | Additional IDS rules file |
| `--duration duration` | `0` | Stop after this duration |
| `--alert-file` / `--alert-format` / `--alert-webhook` | – | Emit findings to a sink |
| `--quiet` | `false` | Suppress per-packet output |

Process attribution is **optional and build-tagged** to keep the default binary
lean. Build the fused binary on Linux with:

```bash
make build-syscalld          # or: go build -tags syscalld
sudo ./build/lamprey-syscalld monitor eth0 --filter "tcp and port 443"
```

Attribution is only reliable when the sensor uses eBPF. In its `/proc` polling
fallback, the sensor reports no PID and misses connections that last under about a
second; Lamprey then leaves those flows unattributed rather than guessing.

Without the `syscalld` tag, `monitor` runs capture + detection only and prints
*"Process attribution: disabled"*. The fused build requires the sibling
`../syscalld` checkout (wired via a `replace` directive) and Linux + `CAP_NET_RAW`.

---

### `lamprey stream`

Start the WebSocket streaming server. Clients connect to `/ws` and receive analysis events as JSON. Feed it from a PCAP (`--pcap`) or a live interface (`--iface`).

```
lamprey stream [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--host string` | `127.0.0.1` | Bind address for the WebSocket server |
| `--port int` | `8765` | Bind port |
| `--pcap string` | – | Replay a PCAP file as analysis events |
| `--iface string` | – | Live-capture an interface and stream events (Linux) |
| `--replay-buffer int` | `10000` | Events kept for clients that connect after `--pcap` broadcasting finishes. A warning is printed if events are dropped |
| `--token string` | – | Bearer token required on `/ws` connections (or `LAMPREY_STREAM_TOKEN` env var) |
| `--allow-origin strings` | – | Extra browser `Origin`s allowed to connect (loopback origins and non-browser clients without an `Origin` header are always allowed) |
| `--tls-cert string` | – | TLS certificate PEM file (enables `wss://`) |
| `--tls-key string` | – | TLS private key PEM file (enables `wss://`) |

**Examples:**

```bash
# Default (localhost only), no source — idle server
lamprey stream

# Replay a capture's events to connected clients
lamprey stream --pcap capture.pcap

# Live-stream from an interface on all addresses
sudo lamprey stream --iface eth0 --host 0.0.0.0 --port 9000
```

Stop with `Ctrl+C` or `SIGTERM`.

---

### `lamprey history`

Inspect and diff saved analysis sessions persisted via `analyze --save`.

```bash
lamprey history list sessions.jsonl              # list all saved sessions
lamprey history diff sessions.jsonl              # diff the last two sessions
lamprey history diff sessions.jsonl 0 2          # diff session 0 vs session 2
```

Reports newly appeared/removed hosts, new open ports, new TLS JA3/JA4 fingerprints, and packet/finding deltas against a baseline.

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
Exposes eight MCP tools (`lamprey_analyze`, `lamprey_credentials`, `lamprey_hosts`, `lamprey_report`, `lamprey_dns`, `lamprey_tls`, `lamprey_scan`, `lamprey_flows`) with `CallTool()` dispatch. The stdio transport is implemented in `cmd/lamprey/cmd/serve.go` as a JSON-RPC 2.0 loop.

**v2 packages**
- **`reassembly/`** — reconstructs ordered, deduplicated, gap-flagged TCP streams so detectors see whole messages, not lone segments.
- **`dns/`** — tolerant DNS parser (compression-pointer safe) with tunneling and DGA heuristics.
- **`tls/`** — parses ClientHello/ServerHello for SNI/ALPN/versions/ciphers and computes JA3 and JA4 fingerprints (no decryption).
- **`scanner/`** — multi-pattern IDS engine; adaptively uses `bytes.Index` for small rule sets and Aho-Corasick for large ones. Loads YAML/JSON rules and a Suricata subset.
- **`filter/`** — pure-Go tcpdump-style capture-filter language.
- **`flow/`** — bidirectional conversation accounting (bytes/packets/duration/flags).
- **`oui/`**, **`fingerprint/`**, **`geoip/`**, **`ioc/`** — host enrichment: MAC vendor, p0f-style passive OS, optional CSV GeoIP/ASN, and local IOC matching.
- **`alert/`** — CEF/LEEF/syslog/JSONL formatters with file and webhook sinks.
- **`carve/`** — extracts HTTP artifacts from reassembled streams (opt-in, size-capped, path-sanitized).
- **`store/`** — append-only JSON-Lines session persistence.
- **`pipeline/`** — generic order-preserving worker-pool powering concurrent dissection.

---

## MCP Server

Lamprey can run as an MCP server, making its analysis tools available to AI agents and MCP-compatible clients.

### stdio transport

```bash
lamprey serve
```

The server reads JSON-RPC 2.0 requests from stdin and writes responses to stdout. Supported methods: `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, `notifications/initialized`.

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
| `format` | string | no | `json` | Output format: `json`, `table`, `csv`, `yaml`, `sarif`, `html` |

**`lamprey_dns`** — DNS tunneling / DGA findings.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `pcap_file` | string | yes | Path to PCAP file |

**`lamprey_tls`** — TLS handshake metadata (SNI, ALPN) and JA3/JA4 fingerprints.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `pcap_file` | string | yes | Path to PCAP file |

**`lamprey_scan`** — IDS signature matches (built-in rules plus optional rules file).

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `pcap_file` | string | yes | Path to PCAP file |
| `rules_file` | string | no | Additional YAML rules file |

**`lamprey_flows`** — bidirectional flow/conversation records.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `pcap_file` | string | yes | Path to PCAP file |

### MCP Resources & Prompts

In addition to the 8 tools above, `lamprey serve` advertises and implements:
- **Resources** (`resources/list`, `resources/read`):
  - `lamprey://rules/default` — built-in IDS signature rules (JSON)
  - `lamprey://config/defaults` — default `LampreyConfig` settings (JSON)
- **Prompts** (`prompts/list`, `prompts/get`):
  - `triage_pcap` — full incident-response PCAP triage workflow
  - `hunt_c2_beacons` — C2 beacon, DNS tunneling/DGA/DoH, and TLS JA3/JA4 hunting workflow
  - `audit_credentials` — cleartext credential & HTTP body secret audit workflow

### Environment Variables

| Variable | Used by | Description |
|----------|---------|-------------|
| `LAMPREY_ALLOWED_DIR` | `serve` (MCP) | Optional root directory confining MCP PCAP and rules file reads |
| `LAMPREY_STREAM_TOKEN` | `stream` | Bearer token required on `/ws` WebSocket upgrades (alternative to `--token`) |
| `LAMPREY_DATA_DIR` | root / `dw` / `marshald` | Default data directory for SVIDs and registry keys (default `~/.lamprey`) |
| `DARKWARDEN_JOIN_TOKEN` | root (`--dw-url`) | Single-use join token for Darkwarden mTLS enrollment (preferred over `--dw-token`) |
| `LAMPREY_PUBLIC_URL` | root (`--marshald-url`) | Public endpoint URL advertised when registering with Marshald |

### Smithery configuration

`smithery.yaml` defines the stdio start command. The optional `allowedDir` config value is passed as `LAMPREY_ALLOWED_DIR`.

```yaml
startCommand:
  type: stdio
  configSchema:
    type: object
    properties:
      allowedDir:
        type: string
        description: "Optional root directory confining MCP PCAP and rules file access"
  exampleConfig:
    allowedDir: "./lamprey-data"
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

410 tests (plus a separate GUI module suite, which needs the frontend built first: `cd gui/frontend && npm ci && npm run build`) cover all packages: config, capture (PCAP/PCAPNG parsing, IPv4/IPv6/TCP/UDP, streaming loader, writer), TCP reassembly, dissection, credential detection, DNS, TLS/JA3/JA4, the Aho-Corasick scanner, packet filter, flows, OUI, fingerprinting, GeoIP, IOC, alerts, carving, store, the concurrent pipeline, reporting, the WebSocket server, MCP tools, and CLI commands.

Also:

```bash
make corpus             # re-run the labelled detection corpus and regenerate docs/DETECTION.md
make fuzz FUZZTIME=60s  # fuzz every parser (pcap, L2-L4, DNS, TLS, HTTP, QUIC, rules, ...)

# Short output
make test-short

# Run a specific package
go test ./pkg/detector/ -v
```

---

## Tech Stack

| Component | Library / Tool |
|-----------|---------------|
| Language | Go 1.26 |
| CLI | Cobra (spf13/cobra) |
| Configuration | Go structs with yaml/json tags |
| PCAP parsing | Pure Go (`encoding/binary`) |
| YAML output | gopkg.in/yaml.v3 |
| WebSocket server | gorilla/websocket |
| MCP server | Custom JSON-RPC 2.0 over stdio |
| Build | `go build`, `CGO_ENABLED=0` |
| Tests | `go test` (stdlib) |
