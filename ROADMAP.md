# Lamprey v2.0 Roadmap

Status: **proposed** · Target version: **2.0.0** · Authoring date: 2026-06-20

This roadmap covers value **not currently in Lamprey**, derived from an audit of the
actual source (not the README/ARCHITECTURE claims). Every item carries an explicit
**Fit verdict** against Lamprey's hard constraints. Items that fail the fit test are
listed in [§Rejected / Deferred](#rejected--deferred-evaluated-and-excluded) with the
reason, so the "is this the right fit?" decision is recorded rather than implied.

---

## Fit criteria (a feature must satisfy ALL of these)

These are non-negotiable, taken from `CLAUDE.md` Hard Rules + project identity:

1. **Pure Go, `CGO_ENABLED=0`.** No libpcap, no cgo-only dependencies. Live capture
   stays on the existing raw-socket path (`pcapgo.NewEthernetHandle`).
2. **Defensive posture.** Lamprey observes, dissects, detects, and reports. No active
   scanning, exploitation, or offensive tooling.
3. **Multi-modal parity.** New analysis capabilities should be reachable from the CLI
   first, then surfaced through MCP / WebSocket / GUI as appropriate.
4. **Test discipline.** Current suite is 171 tests, all green. Every feature lands with
   tests; `make test` stays green; `CGO_ENABLED=0` builds for all Makefile targets.
5. **GitLab only.** No GitHub artifacts, licenses, or attributions added without
   explicit permission.

A feature is only added to the roadmap below once it passes **all five**. Where a
desirable capability fails one, it is moved to Rejected/Deferred with the failing rule.

---

## Current state (audit baseline)

| Area | Today | Hard limit found in code |
|------|-------|--------------------------|
| Capture | Legacy PCAP, Ethernet→IPv4→TCP | `parsePacket` returns early for non-IPv4 and non-TCP; **UDP & IPv6 payloads never parsed** |
| PCAP format | Classic `.pcap` magic only | **No PCAPNG** despite `pcapgo` import |
| Reassembly | none | Per-packet scan; **no TCP stream reassembly** |
| Dissection | port map + 6 payload signatures | `checkPort` needs a TCP header → **UDP/53 DNS never detected** |
| IDS scanner | `pkg/scanner`, `bytes.Index` per rule | GUI-only, 1 hardcoded rule, **not multi-pattern, not in CLI** |
| Live capture | `StartLiveCapture` exists | **GUI-only**; no CLI command, no BPF filter, no pcap write |
| Streaming | WS broadcaster | **No source feeds it** — `lamprey stream` emits nothing |
| Enrichment | TTL→OS guess, peer set | No OUI, GeoIP, ASN, JA3/JA4, flow byte counts |
| Output | JSON/table/CSV/YAML | No syslog/SIEM/webhook/SARIF/HTML; whole-file in-memory load |
| Docs | `ARCHITECTURE.md`/`CLAUDE.md` say `internal/` | Code is in `pkg/` → **path drift** |

---

## Phase 0 — Foundation correctness (blocking) — ✅ COMPLETE (2026-06-20)

These fix engine blind spots. Detection features in later phases are unsound until
these land, so Phase 0 ships first.

**Status:** all items implemented, tested, and verified end-to-end on the built
binary (DNS-over-UDP now detected; credentials split across TCP segments caught
with `--reassemble`). New packages/files: `pkg/reassembly`, `pkg/capture`
UDP/IPv6/PCAPNG/streaming parsing, Linux-tagged live capture. All six Makefile
cross-compile targets build with `CGO_ENABLED=0`; full suite green; race-clean.

### 0.1 UDP parsing
- **What:** Parse the UDP header in `capture.parsePacket`; populate a new
  `ParsedPacket.UDP` and `Payload` for UDP. Add `UDPHeader` mirroring `TCPHeader`.
- **Why it fits:** Pure byte parsing, no new deps. Unblocks DNS/DHCP/NTP/SNMP/QUIC.
- **Correctness:** `dissector.checkPort` must accept UDP src/dst ports (today it returns
  nil without `packet.TCP`); `anomaly.FlowKey` and `target.Process` must handle UDP flows.
- **Fit verdict:** ✅ Core to identity; current omission is a defect.

### 0.2 IPv6 parsing
- **What:** Parse IPv6 (ethertype `0x86DD`), extension-header chain to L4, surface src/dst.
- **Why it fits:** Pure parsing; IPv6 is mainstream traffic the engine silently drops.
- **Correctness:** `FormatIP`/`IPHeader` are IPv4-shaped today — generalize address
  formatting; flow keys must be address-family aware.
- **Fit verdict:** ✅

### 0.3 PCAPNG support
- **What:** Detect PCAPNG (`0x0A0D0D0A`) and parse Section Header / Interface Description /
  Enhanced Packet blocks. Keep the hand-rolled legacy path; add a format sniffer.
- **Why it fits:** `pcapgo` (already a dependency) provides a pure-Go `NgReader` — no cgo.
- **Correctness:** Per-interface timestamp resolution (`if_tsresol`); preserve current
  legacy behavior byte-for-byte (regression test against `test.pcap`).
- **Fit verdict:** ✅ Uses an existing pure-Go dep.

### 0.4 TCP stream reassembly
- **What:** Bidirectional flow reassembly so dissection/credential/IDS scanning runs on
  reassembled streams, not lone segments. Bounded per-flow buffers with eviction.
- **Why it fits:** Pure Go (`gopacket/reassembly` is pure-Go, or a focused in-house
  reassembler). Dramatically raises detection recall.
- **Correctness:** Handle out-of-order, retransmits, gaps; cap memory; deterministic
  flush on FIN/RST/timeout. Detectors gain a "reassembled stream" entry point alongside
  the existing per-packet API (keep both — streaming live use still needs per-packet).
- **Fit verdict:** ✅ — but **gate behind a flag** initially (`--reassemble`) to protect
  the low-memory live path.

### 0.5 Bounded-memory PCAP loader
- **What:** Stream packets from disk via a callback/iterator instead of
  `os.ReadFile` + full `[]*ParsedPacket`. Keep a slice-returning convenience wrapper.
- **Why it fits:** Large captures currently OOM; pure refactor.
- **Correctness:** Identical results to current loader on `test.pcap`; constant memory
  on large inputs (benchmark proof).
- **Fit verdict:** ✅

### 0.6 Documentation/path drift fix — ✅ DONE (2026-06-20)
- **Decision:** Keep the `pkg/` layout; fix the docs. (Confirmed by maintainer.)
- **What was done:** `ARCHITECTURE.md`, `CLAUDE.md`, and `README.md` updated to reference
  `pkg/` instead of the non-existent `internal/`; added the previously undocumented
  `pkg/scanner/` and `gui/` to the structure listings.
- **Fit verdict:** ✅ Hygiene; zero risk.

---

## Phase 1 — Detection depth — ✅ COMPLETE (2026-06-20)

**Status:** all items implemented, tested, and verified end-to-end. New packages:
`pkg/dns` (parser + tunneling/DGA), `pkg/tls` (ClientHello/ServerHello + JA3 +
JA4). `pkg/scanner` rebuilt as an Aho-Corasick multi-pattern engine with
YAML/JSON rule files and a Suricata-subset importer; wired into `analyze`
(`--dns/--tls/--ids/--rules`) and a new `lamprey scan` command. `pkg/detector`
gained JWT/NTLM/provider-token patterns with validators and an entropy-gated
generic matcher. `pkg/dissector` added DHCP/NTP/SNMP/SMB/RDP/LDAP/MQTT/SIP/HTTP2.
Full suite green (216 tests); all six cross-compile targets build CGO-free.

### 1.1 DNS dissection + tunneling/DGA detection *(depends on 0.1)*
- **What:** Parse DNS over UDP/TCP (qname, qtype, rcode, answers). Heuristics for
  DNS tunneling (high TXT/NULL volume, long labels, high entropy qnames) and DGA-style
  domains (n-gram/entropy scoring).
- **Fit verdict:** ✅ Pure Go; high defensive value; UDP now available.

### 1.2 TLS metadata + JA3/JA4 fingerprinting
- **What:** Parse TLS `ClientHello`/`ServerHello` from the TCP stream: **SNI**, ALPN,
  cipher list, cert CN/SAN/issuer/validity. Compute **JA3** and **JA4** fingerprints.
- **Why it fits:** This is the single biggest visibility win for an HTTPS-heavy world —
  all from clear-text handshake bytes, no decryption, pure Go.
- **Correctness:** Handle TLS record fragmentation (needs 0.4 reassembly); JA3/JA4 must
  match reference vectors (golden tests against known hashes).
- **Fit verdict:** ✅ Flagship v2 feature.

### 1.3 Real IDS signature engine
- **What:** Replace `pkg/scanner`'s per-rule `bytes.Index` with **Aho-Corasick**
  multi-pattern matching. Add rule loading from file (custom YAML/JSON), and a
  **Suricata-rule subset** importer (content/nocase/offset/depth/pcre-lite). Wire into
  CLI (`lamprey scan` + integrated into `analyze`), MCP, WebSocket, and GUI.
- **Why it fits:** Pure Go (Aho-Corasick is trivial pure-Go or a small dep). Makes the
  README's "high-performance multi-pattern engine" actually true.
- **Correctness:** Benchmark vs current; rule-parse fuzz tests; severity mapping aligned
  with `detector.Severity`. **Scope note:** advertise "Suricata-subset," not full parity.
- **Fit verdict:** ✅ Core IDS promise; **bound scope to a documented rule subset.**

### 1.4 Credential detection v2
- **What:** Add NTLM/Kerberos artifacts, SNMP community strings, HTTP form-body and
  multipart parsing, JWT structural detection. Add **entropy-based secret detection** and
  **validators** (AWS key prefix+length, JWT three-segment, base64/hex sanity) to cut
  false positives. Severity tuning.
- **Fit verdict:** ✅ Pure Go; extends existing `detector` cleanly. Validators are the
  correctness centerpiece — must lower FP rate measurably (test corpus before/after).

### 1.5 Additional protocol dissectors
- **What:** DHCP, NTP, SNMP, SMB, RDP, LDAP, MQTT, SIP, QUIC *detection* (not decrypt),
  HTTP/2 cleartext (h2c). Extend `PortMap` + payload signatures.
- **Fit verdict:** ✅ Incremental, pure parsing. Prioritize DHCP/SMB/QUIC-detect by
  defensive value. QUIC payload decryption is **out** (see Deferred).

---

## Phase 2 — Live operations — ✅ COMPLETE (2026-06-20)

**Status:** implemented and verified. New `lamprey sniff` command (pure-Go
raw-socket capture, tcpdump-style filter via new `pkg/filter`, write-to-PCAP via
new `capture.PcapWriter`, `--count`/`--duration` limits, `--list`); live capture
is Linux-only and errors cleanly without CAP_NET_RAW. `stream` command now feeds
real analysis events from a PCAP replay (`--pcap`) or live interface (`--iface`)
— the WebSocket broadcast path is proven end-to-end by an integration test that
dials a client and receives the broadcast. 224 tests green; all targets CGO-free.

### 2.1 `lamprey sniff` CLI command
- **What:** First-class live capture command on the existing raw-socket path:
  interface select, **BPF-style filter** (pure-Go expression or `golang.org/x/net/bpf`),
  duration/packet limits, **write-to-pcap/pcapng** with rotation, run the full analysis
  pipeline live.
- **Why it fits:** `StartLiveCapture` already exists pure-Go; this just exposes it to CLI
  users (today only the GUI can sniff) and honors the README's headline feature.
- **Correctness:** Honor the existing safety rule — **bind/privilege behavior documented;
  non-promiscuous default**; graceful SIGINT flush. BPF via `x/net/bpf` keeps it cgo-free.
- **Fit verdict:** ✅ Closes a real gap between docs and CLI.

### 2.2 Wire the live pipeline → WebSocket
- **What:** Connect capture→dissect→detect→anomaly output into the `stream` server so
  `lamprey stream --iface eth0` actually broadcasts analysis events (currently emits none).
- **Correctness:** Keep `127.0.0.1` default bind (hard rule); backpressure/bounded
  channels so a slow client can't stall capture.
- **Fit verdict:** ✅ Makes an existing-but-inert feature real.

---

## Phase 3 — Enrichment & intelligence — ✅ COMPLETE (2026-06-20)

**Status:** implemented and verified end-to-end (dependency-free; MMDB GeoIP can
layer on later). New packages: `pkg/flow` (bidirectional conversation accounting),
`pkg/oui` (MAC vendor + LAA/multicast), `pkg/fingerprint` (p0f-style passive OS
from SYN TTL/window/MSS — TCP options now parsed), `pkg/geoip` (CSV CIDR/range
lookup, optional/inert without a DB), `pkg/ioc` (local IP/domain/hash feeds with
parent-domain matching). Wired into `analyze` as Flows, IOC Matches, and Host
Enrichment sections (`--flows/--ioc/--geoip`). 238 tests green; all targets CGO-free.

### 3.1 GeoIP + ASN enrichment
- **What:** Optional MaxMind GeoLite2 lookup (country/city/ASN) on observed IPs.
- **Why it fits:** `oschwald/maxminddb-golang` is **pure Go**. DB is an optional runtime
  file (not bundled) — no cgo, no licensing baggage in-repo.
- **Correctness:** Fully optional; absent DB → feature silently disabled, no errors.
- **Fit verdict:** ✅ with the optional-DB design.

### 3.2 MAC OUI vendor lookup
- **What:** Resolve MAC prefixes to vendors in host profiles.
- **Fit verdict:** ✅ Embeddable OUI table (pure data), tiny, deterministic.

### 3.3 Flow / conversation accounting
- **What:** Bidirectional flow records (5-tuple, bytes/packets each direction, start/end,
  duration, flags seen). Today `target.Peers` is just a `bool` set — no volume.
- **Why it fits:** Foundational data model upgrade; enables NetFlow/IPFIX-style export and
  better anomaly baselines.
- **Fit verdict:** ✅ Pure Go; high analytical value.

### 3.4 Passive OS fingerprinting (p0f-style)
- **What:** Replace crude TTL-bucket `GuessOS` with SYN-fingerprinting (TTL + window +
  options/MSS signatures).
- **Fit verdict:** ✅ Pure Go; meaningfully more accurate. Ship a curated signature set.

### 3.5 Local threat-intel / IOC matching
- **What:** Match observed IPs/domains/file-hashes against local IOC lists (plain files /
  STIX-lite). Flag hits as findings.
- **Why it fits:** **Local feeds only** keeps it pure/offline and avoids network calls.
- **Fit verdict:** ✅ — local-only. (Live feed fetching → Deferred; needs network-egress
  policy decision.)

---

## Phase 4 — Output, integration & alerting — ✅ COMPLETE (2026-06-20)

**Status:** implemented and verified end-to-end (dependency-free). New packages:
`pkg/alert` (CEF/LEEF/syslog/JSONL formatters + file & webhook sinks, webhook
tested via httptest), `pkg/carve` (HTTP artifact extraction, size-capped, path-
sanitized, opt-in), `pkg/store` (append-only JSONL session persistence). Reporter
gained SARIF 2.1.0 and self-contained HTML formats (HTML output is escaped).
`config.LoadConfig` reads a YAML config over defaults. `analyze` gains
`--alert-file/--alert-format/--alert-webhook`, `--carve`, `--save`, and now writes
status to stderr so stdout stays clean for json/sarif/csv piping. 257 tests green;
all targets CGO-free.

### 4.1 Alert/event outputs
- **What:** Syslog (RFC 5424), **CEF/LEEF** for SIEM, JSON-lines to file, and webhook
  POST for findings/anomalies/IDS hits.
- **Fit verdict:** ✅ Pure Go. Webhook is opt-in/explicit (network egress) and documented.

### 4.2 Report formats: SARIF + HTML
- **What:** Add SARIF (tooling/CI ingestion) and a self-contained HTML report to the
  existing reporter formats.
- **Fit verdict:** ✅ Pure templating; extends `reporter` enum cleanly.

### 4.3 Artifact / file carving *(opt-in)*
- **What:** Reconstruct and extract files transferred over HTTP/FTP/SMTP from reassembled
  streams, to an output dir.
- **Why it fits:** Pure Go once 0.4 lands; standard DFIR capability.
- **Correctness:** **Off by default** (writes attacker-controlled bytes to disk); size
  caps, path sanitization, type allow-list. Treat security of the carver itself as a
  first-class requirement.
- **Fit verdict:** ✅ with strict guardrails.

### 4.4 Embedded persistence + query
- **What:** Optional embedded store for sessions/findings/flows with a query command.
- **Why it fits:** Use **bbolt** or **modernc.org/sqlite (pure-Go SQLite)** — both cgo-free.
- **Correctness:** **CGO SQLite (`mattn/go-sqlite3`) is forbidden** by the hard rule —
  must use the pure-Go driver. Optional; in-memory remains the default.
- **Fit verdict:** ✅ only via pure-Go storage.

### 4.5 Config file
- **What:** YAML config (already have `yaml.v3`) for thresholds, rule paths, outputs;
  flags override file.
- **Fit verdict:** ✅ Trivial, improves operability.

---

## Phase 5 — Performance & scale — ✅ COMPLETE (2026-06-20)

**Status:** implemented and verified. New `pkg/pipeline` (generic, order-preserving
worker-pool map). `dissector.DissectManyConcurrent` runs the parallel pipeline,
race-clean (`go test -race`) with deterministic, serial-identical output; stats
are now mutex-protected. `analyze --workers N` enables it. Benchmarks added across
scanner and dissector; the scanner now **adaptively** chooses linear (bytes.Index)
for small rule sets and Aho-Corasick for large ones — proven by benchmark
(small 3.2µs/630MB·s; 1000 rules: Aho 25.8µs beats linear 35.6µs). This corrects
the earlier finding that the map-based automaton was slower for few patterns.
264 tests green; all targets CGO-free.

### 5.1 Concurrent pipeline
- **What:** Worker-pool fan-out for dissection/detection with ordered result merge;
  reuse buffers to cut allocations.
- **Correctness:** Deterministic output ordering; race-clean (`go test -race`); no change
  to results vs serial path.
- **Fit verdict:** ✅ Pure Go; pairs with 0.5.

### 5.2 Benchmarks + regression gates
- **What:** `go test -bench` suite (parse/dissect/scan throughput) + a tracked baseline so
  perf regressions fail CI.
- **Fit verdict:** ✅ Directly supports the "high-performance" claim with evidence.

---

## Phase 6 — Surfaces (MCP / GUI) — ✅ COMPLETE (2026-06-20)

**Status:** implemented and verified end-to-end. MCP server gained four tools —
`lamprey_dns`, `lamprey_tls`, `lamprey_scan`, `lamprey_flows` — verified through
the real `serve` stdio JSON-RPC (tools/list returns 8; tools/call runs them). GUI
backend upgraded: the live engine now loads the built-in IDS ruleset, and
`AnalyzePCAP` returns DNS-threat, TLS-fingerprint, IDS-match, and flow sections in
addition to the originals. Root suite 267 tests green; GUI module builds and tests
green; all cross-compile targets CGO-free.

### 6.1 MCP expansion
- **What:** New tools — `lamprey_flows`, `lamprey_dns`, `lamprey_tls`, `lamprey_scan` —
  plus MCP **resources** (e.g., loaded rule set) and **prompts** (triage workflows).
- **Fit verdict:** ✅ Extends existing stdio JSON-RPC server.

### 6.2 GUI upgrades
- **What:** Surface DNS/TLS/JA3, flow graph, GeoIP map, IDS rule management, alert feed.
- **Fit verdict:** ✅ Wails GUI already exists; additive.

---

## v2.1 — Enhancements & quality-of-life — ✅ COMPLETE (2026-06-20)

A follow-on set of high-value, in-scope additions (all pure-Go/stdlib, tested;
289 root tests green, all cross-compile targets CGO-free):

1. **HTTP decode + transactions** (`pkg/httpx`): de-chunk and gzip/deflate
   decompress HTTP bodies before credential/IDS scanning (closes a real recall
   blind spot — verified: secrets recovered from a gzipped body); HTTP
   Transactions report section; `carve` now extracts chunked/compressed artifacts.
2. **DNS answer decoding**: A/AAAA/CNAME/NS/TXT records, `ResolvedIPs`,
   `IsNXDomain`; resolved-IP (passive-DNS) IOC matching.
3. **ICMP + ARP parsing**: with ARP-spoof (IP↔MAC conflict) and ICMP echo-sweep
   anomaly detection.
4. **TLS certificate inspection**: leaf subject/issuer/SAN/validity/key-size with
   expired/self-signed/weak-key/weak-signature warnings.
5. **Full live pipeline + alerting** in `sniff`: dissection + credentials + IDS +
   DNS + anomalies emitted live to file/syslog/CEF/LEEF/webhook sinks.
6. **Top-N rollups**: top talkers, destination ports, protocols.
7. **CI ergonomics**: `--fail-on <severity>` exit gate, `-o/--output`.
8. **`--filter` + `--limit`** on `analyze` (reuses the filter language).
9. **`lamprey rules validate|list`** and `--config` (YAML seeds unset flags).
10. **MaxMind `.mmdb` reader** (pure-Go binary-tree + data-section decoder);
    `--geoip` auto-detects `.mmdb` vs CSV.

---

## v2.2 — Advanced capabilities — ✅ COMPLETE (2026-06-20)

Previously-deferred items, now built in pure Go (no CGO), each tested:

1. **Active recon** (`pkg/probe`, `lamprey probe`): concurrent TCP-connect port
   scanning, banner grabbing, and CIDR host discovery via the stdlib dialer.
2. **TLS decryption** (`pkg/tlsdecrypt`, `lamprey tls-decrypt`): decrypts captured
   TLS 1.3 and 1.2 AES-GCM application data from an NSS key-log (SSLKEYLOGFILE)
   using stdlib `crypto/hkdf`+`crypto/cipher`. Verified by round-trip tests
   against the real `crypto/tls` stack and end-to-end on a generated pcap.
3. **Suricata/Snort rule parity** (`pkg/scanner` rule engine): L3/L4 headers,
   multiple contents with negation/offset/depth/distance/within/nocase, multiple
   PCREs, and stateful flowbits; `lamprey scan --suricata`, `rules --suricata`,
   `sniff --suricata`, and `monitor --suricata`.
4. **ML anomaly detection** (`pkg/mlanomaly`): a pure-Go Isolation Forest scoring
   per-flow feature vectors; `analyze --ml`.
5. **In-kernel BPF capture** (`pkg/filter.CompileBPF` + `capture.StartLiveCaptureCtxBPF`):
   compiles common filters to classic BPF and attaches them to the AF_PACKET
   socket (SO_ATTACH_FILTER) — high-performance kernel-side filtering, no libpcap,
   no CGO; verified with the BPF userspace VM. `lamprey sniff` uses it automatically.
6. **Production Hardening & Parity (v0.5.0-RC)**: async deduplicated alert pipeline,
   C2 beacon detector, windowed live TCP reassembly, rotating PCAP ring buffer,
   JA3/JA4 IOC matching, expanded IEEE OUI table, QUIC v1/v2/VersionNegotiation
   detection, DoH heuristics, chunked streaming `analyze`, WebSocket Bearer auth +
   TLS `wss://` + replay-on-connect + live alerts, `lamprey history list|diff`,
   MCP v2 parity + `resources/*` + `prompts/*` + `isError`, full Wails GUI v2
   parity & rule manager, and full test coverage across all 31 packages + GUI.

> Scope note: the project owner sets scope. The table below records only the
> genuine mechanical constraint that remains (cgo-requiring libpcap), which is
> moot because the pure-Go AF_PACKET + kernel-BPF path supersedes it.

### syscalld integration — ✅ COMPLETE (2026-06-21)

`lamprey monitor` fuses live network detection with **host process attribution**
(which PID/process/UID owns each flow) by embedding the syscalld sensor library
(`pkg/hostattr`). This is the non-duplicative NDR×endpoint correlation: Lamprey
keeps wire-level analysis; syscalld supplies the owning process. Integration is
**optional and build-tagged** (`-tags syscalld`, `make build-syscalld`, Linux)
with a local `replace … => ../syscalld`, so the default binary pulls no new
dependencies and `monitor` degrades to capture+detection only. Verified: default
vs tagged builds both compile/run; attributor ingest/lookup unit-tested under the
tag; stub path tested by default. (Note: syscalld is, per the portal spec, the
sensor backbone for aegis/sentinel/agora; Lamprey now consumes it the same way.)

## Rejected / Deferred (evaluated and excluded)

| Capability | Verdict | Reason (which fit rule fails) |
|------------|---------|-------------------------------|
| libpcap / `gopacket/pcap` capture backend | ❌ Rejected | Violates "pure Go, no libpcap, `CGO_ENABLED=0`" (rules 1). Keep raw-socket path. |
| CGO SQLite (`mattn/go-sqlite3`) | ❌ Rejected | cgo dependency (rule 1). Use bbolt / pure-Go sqlite instead (4.4). |
| eBPF/XDP high-rate capture | ⏸ Deferred | `cilium/ebpf` is pure-Go but **Linux-only + kernel-version coupled**; breaks cross-platform parity and adds heavy complexity. Revisit if line-rate capture becomes a goal; would ship behind a Linux build tag. |
| QUIC/TLS **decryption** | ❌ Rejected | Requires keys/active interception; against defensive posture (rule 2). Detection-only is in 1.5. |
| Active port/vuln scanning, packet injection, MITM | ❌ Rejected | Offensive (rule 2). Lamprey is passive/observational. |
| Live-fetched threat-intel feeds (auto-pull) | ⏸ Deferred | Network egress + supply-chain/trust policy decision needed. Local IOC files ship now (3.5); auto-fetch revisited with an explicit egress policy. |
| ML/deep-learning anomaly model | ⏸ Deferred | Heavy deps, training/data pipeline, explainability cost. Keep the statistical Z-score core; flow accounting (3.3) improves it first. Revisit only with a concrete, evaluable accuracy target. |
| Full Suricata/Snort rule-language parity | ⏸ Deferred/Scoped | Full grammar is a multi-quarter effort. Ship a **documented subset** (1.3); full parity stays out of scope for 2.0. |
| Protocol decoders requiring cgo libs (e.g., some codecs) | ❌ Rejected | Rule 1. Only pure-Go decoders are admitted. |

---

## Suggested sequencing & dependencies

```
Phase 0 (correctness)  ──►  Phase 1 (detection)  ──►  Phase 3 (enrichment)
   0.4 reassembly ─────────► 1.2 TLS/JA3, 4.3 carving
   0.1 UDP ───────────────► 1.1 DNS, 1.5 DHCP/SNMP
Phase 2 (live) can start after 0.1/0.5 (independent of 0.4)
Phase 4/5/6 layer on top once the data model (3.3 flows) is stable
```

**Recommended v2.0 cut line:** Phases 0–3 + 4.1/4.2 deliver the headline jump
(UDP/IPv6/PCAPNG, reassembly, DNS+TLS/JA3, a real IDS engine, live CLI sniffing, GeoIP,
flows, SIEM output). Phases 4.3–6 are strong v2.1 candidates.

---

## Acceptance gates (every item)

1. `make test` green; new tests cover the feature (suite grows from 171).
2. `make build-all` succeeds with `CGO_ENABLED=0` (all Makefile targets, per hard rule).
3. `go test -race` clean for anything touching the live/concurrent path.
4. No new GitHub artifacts/attributions; GitLab-only.
5. Docs (README/ARCHITECTURE/CLAUDE) updated in the same change — no new drift.
</content>
</invoke>
