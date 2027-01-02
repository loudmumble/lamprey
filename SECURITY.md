# Security policy

Lamprey parses untrusted input (packet captures, live traffic, rule files, key logs) and is often run with raw-socket privileges. Parser bugs are security bugs, and we treat them that way.

## Reporting a vulnerability

Please report privately through **GitHub Security Advisories**: on the repository page, open the *Security* tab and choose *Report a vulnerability*. Do not open a public issue for anything exploitable.

Include, if you can:
- the Lamprey version (`lamprey --version`) and platform
- the command line used
- a minimal capture or input that reproduces the problem (or a script that generates one)
- what happened (crash, hang, memory blow-up, file written outside the target directory, etc.)

You may also contact **dev@loudmumble.com** directly. You should get an acknowledgement within 72 hours. Fixes for confirmed issues ship in a patch release with a regression test, and the reporter is credited unless they ask not to be.

## Supported versions

Only the latest release receives security fixes during the 0.x series.

## Scope

In scope:
- Crashes, hangs or unbounded memory/CPU use triggered by a crafted capture, packet, rule file or key log
- Path traversal or arbitrary file writes (`--carve`, `-o`, alert files, MCP tools; see `LAMPREY_ALLOWED_DIR`)
- Authentication or origin-check bypasses in the WebSocket server (`lamprey stream`)
- SSRF through `--alert-webhook` beyond the documented policy (link-local, metadata and multicast addresses are blocked; loopback and RFC1918 are allowed by design)
- Secrets leaking when redaction is on (the default)

Out of scope:
- Detection misses or false positives. Open a normal issue, ideally with a scenario for `internal/corpus`.
- Issues that need an attacker who already controls the local user account running Lamprey

## Hardening already in place

- Every parser that reads untrusted bytes has a Go fuzz target (`make fuzz`), and CI fuzzes each one on every pull request.
- Live capture stops on `--duration`/SIGINT even on a quiet interface. Analysis buffers are bounded.
- Release binaries are built in GitHub Actions with SHA-256 checksums and Sigstore build-provenance attestations. Verify a download with:

  ```bash
  gh attestation verify lamprey-linux-amd64 --repo loudmumble/lamprey
  sha256sum -c SHA256SUMS --ignore-missing
  ```
