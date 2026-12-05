#!/usr/bin/env bash
# Lamprey — install.sh
# Builds a static CGO_ENABLED=0 binary. No system library dependencies.
# Supports: Arch Linux, Debian/Ubuntu/Kali
#
# NOTE: Uses 'make build-local' (not 'make build', which cross-compiles all platforms).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY_NAME="lamprey"
BINARY_PATH="${SCRIPT_DIR}/build/${BINARY_NAME}"
MAKE_TARGET="build-local"
# Minimum Go version is read from go.mod so it cannot drift from the module
# (go.mod is bumped by `go get -u` / `go mod tidy`).
GO_MOD_VERSION="$(awk '$1=="go"{print $2; exit}' "${SCRIPT_DIR}/go.mod" 2>/dev/null || true)"
GO_MOD_VERSION="${GO_MOD_VERSION:-1.26}"
MIN_GO_MAJOR="$(echo "$GO_MOD_VERSION" | cut -d. -f1)"
MIN_GO_MINOR="$(echo "$GO_MOD_VERSION" | cut -d. -f2)"
INSTALL_FLAG=false

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

log_step() { echo -e "${BOLD}[Step $1]${NC} $2"; }
log_ok()   { echo -e "  ${GREEN}✓${NC} $1"; }
log_warn() { echo -e "  ${YELLOW}⚠${NC} $1"; }
log_err()  { echo -e "  ${RED}✗${NC} $1"; }
die()      { log_err "$1"; exit 1; }

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Builds the ${BINARY_NAME} static binary (CGO_ENABLED=0).
Uses 'make build-local' to build for the current platform only.

Options:
  --install    Copy binary to /usr/local/bin/${BINARY_NAME} after build
  --help       Show this help message
EOF
  exit 0
}

for arg in "$@"; do
  case "$arg" in
    --install) INSTALL_FLAG=true ;;
    --help)    usage ;;
    *) die "Unknown argument: $arg" ;;
  esac
done

# ── Step 1: Detect distro ────────────────────────────────────────────────────
log_step 1 "Detecting Linux distribution"
DISTRO="unknown"
if command -v pacman &>/dev/null; then
  DISTRO="arch"
  log_ok "Arch Linux detected"
elif command -v apt-get &>/dev/null; then
  DISTRO="debian"
  log_ok "Debian/Ubuntu/Kali detected"
else
  log_warn "Unrecognized distro — assuming Go is already installed"
  DISTRO="unknown"
fi

# ── Step 2: Check Go ─────────────────────────────────────────────────────────
log_step 2 "Checking Go installation (need >= ${MIN_GO_MAJOR}.${MIN_GO_MINOR})"
GO_BIN=""
for candidate in go /usr/local/go/bin/go "${HOME}/go/bin/go" "${HOME}/go-sdk/go/bin/go"; do
  if command -v "$candidate" &>/dev/null 2>&1; then
    GO_BIN="$candidate"
    break
  fi
done

if [[ -z "$GO_BIN" ]]; then
  log_err "Go not found."
  if [[ "$DISTRO" == "arch" ]]; then
    echo "  Install with: sudo pacman -S go"
  elif [[ "$DISTRO" == "debian" ]]; then
    echo "  Install with: sudo apt-get install -y golang-go"
    echo "  Or via snap:  sudo snap install go --classic"
  fi
  die "Please install Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ and re-run this script."
fi

GO_VERSION_STR="$("$GO_BIN" version 2>&1)"
GO_VERSION_NUM="$(printf '%s\n' "$GO_VERSION_STR" | sed -nE 's/.*go([0-9]+\.[0-9]+).*/\1/p' | head -n1)"
if [[ -z "$GO_VERSION_NUM" ]]; then
  die "Could not parse Go version from: ${GO_VERSION_STR}"
fi
GO_ACTUAL_MAJOR="$(echo "$GO_VERSION_NUM" | cut -d. -f1)"
GO_ACTUAL_MINOR="$(echo "$GO_VERSION_NUM" | cut -d. -f2)"

if (( GO_ACTUAL_MAJOR < MIN_GO_MAJOR || (GO_ACTUAL_MAJOR == MIN_GO_MAJOR && GO_ACTUAL_MINOR < MIN_GO_MINOR) )); then
  log_err "Go ${GO_VERSION_NUM} is too old. Need >= ${MIN_GO_MAJOR}.${MIN_GO_MINOR}."
  if [[ "$DISTRO" == "arch" ]]; then
    echo "  Upgrade with: sudo pacman -S go"
  elif [[ "$DISTRO" == "debian" ]]; then
    echo "  Upgrade via snap: sudo snap install go --classic"
  fi
  die "Please upgrade Go and re-run."
fi
log_ok "Go ${GO_VERSION_NUM} at ${GO_BIN}"

# The Makefile invokes `go` from PATH. If the Go found above is not the first
# `go` on PATH (or go is not on PATH at all), put its directory first so make
# builds with the version that was just checked.
GO_BIN="$(command -v "$GO_BIN")"
if [[ "$(command -v go 2>/dev/null || true)" != "$GO_BIN" ]]; then
  log_warn "Using Go at ${GO_BIN} — prepending its directory to PATH for make."
  export PATH="$(dirname "$GO_BIN"):${PATH}"
fi

# ── Step 3: Build ────────────────────────────────────────────────────────────
log_step 3 "Building ${BINARY_NAME} (CGO_ENABLED=0, make ${MAKE_TARGET})"
cd "${SCRIPT_DIR}"
make "${MAKE_TARGET}"
log_ok "make ${MAKE_TARGET} completed"

# ── Step 4: Verify build ─────────────────────────────────────────────────────
log_step 4 "Verifying build"

if [[ ! -f "${BINARY_PATH}" ]]; then
  die "Binary not found at ${BINARY_PATH}"
fi
log_ok "Binary exists: ${BINARY_PATH}"

BINARY_SIZE="$(du -sh "${BINARY_PATH}" | cut -f1)"
log_ok "Binary size: ${BINARY_SIZE}"

VERSION_OUTPUT=""
if "${BINARY_PATH}" --version &>/dev/null; then
  VERSION_OUTPUT="$("${BINARY_PATH}" --version 2>&1)"
  log_ok "Version check passed: ${VERSION_OUTPUT}"
elif "${BINARY_PATH}" version &>/dev/null; then
  VERSION_OUTPUT="$("${BINARY_PATH}" version 2>&1)"
  log_ok "Version check passed: ${VERSION_OUTPUT}"
else
  die "Binary exists but failed to run '${BINARY_NAME} --version' or '${BINARY_NAME} version'. Build may be corrupt."
fi

# ── Step 5: Optional install ─────────────────────────────────────────────────
if [[ "${INSTALL_FLAG}" == "true" ]]; then
  log_step 5 "Installing to /usr/local/bin/${BINARY_NAME}"
  if [[ ! -w /usr/local/bin ]]; then
    echo "  Running: sudo install -m 0755 ${BINARY_PATH} /usr/local/bin/${BINARY_NAME}"
    sudo install -m 0755 "${BINARY_PATH}" "/usr/local/bin/${BINARY_NAME}"
  else
    install -m 0755 "${BINARY_PATH}" "/usr/local/bin/${BINARY_NAME}"
  fi
  log_ok "Installed: /usr/local/bin/${BINARY_NAME}"
fi

# ── Summary ──────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}Build successful!${NC}"
echo -e "  Binary : ${BINARY_PATH}"
echo -e "  Size   : ${BINARY_SIZE}"
echo -e "  Version: ${VERSION_OUTPUT}"
if [[ "${INSTALL_FLAG}" == "true" ]]; then
  echo -e "  Installed to /usr/local/bin/${BINARY_NAME}"
fi
echo ""
echo "Run: ./build/${BINARY_NAME} --help"
