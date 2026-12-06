// Package fingerprint performs passive OS fingerprinting from TCP SYN packets,
// in the spirit of p0f: it combines the (normalized) initial TTL, advertised
// window size, MSS, and window scale into an OS-family guess and a compact
// signature string. It is heuristic — a hint, not an assertion.
package fingerprint

import (
	"fmt"

	"github.com/loudmumble/lamprey/pkg/capture"
)

// Result is a passive fingerprint outcome.
type Result struct {
	OS         string  `json:"os"`
	Confidence float64 `json:"confidence"`
	InitialTTL int     `json:"initial_ttl"`
	Signature  string  `json:"signature"`
}

// normalizeTTL maps an observed TTL to the likely initial TTL, accounting for
// hop decrements.
func normalizeTTL(ttl int) int {
	switch {
	case ttl <= 0:
		return 0
	case ttl <= 32:
		return 32
	case ttl <= 64:
		return 64
	case ttl <= 128:
		return 128
	default:
		return 255
	}
}

// FromSYN derives a fingerprint from a SYN packet's TCP header and IP TTL. It
// returns nil if the packet is not a SYN (fingerprinting needs the client's
// initial parameters).
func FromSYN(h *capture.TCPHeader, ttl int) *Result {
	if h == nil || !h.IsSyn() {
		return nil
	}
	initTTL := normalizeTTL(ttl)
	sig := fmt.Sprintf("%d:%d:%d:%d", initTTL, h.WindowSize, h.MSS, h.WindowScale)

	os, conf := classify(initTTL, h.WindowSize, h.MSS, h.WindowScale)
	return &Result{OS: os, Confidence: conf, InitialTTL: initTTL, Signature: sig}
}

func classify(initTTL, win, mss, wscale int) (string, float64) {
	switch initTTL {
	case 64:
		// Linux, macOS, *BSD, Android all default to 64.
		switch {
		case win == 65535 && (wscale == 6 || wscale == 5):
			return "macOS/iOS", 0.7
		case win == 64240 || win == 29200 || win == 5840 || win == 14600:
			conf := 0.75
			if mss == 1460 {
				conf = 0.8
			}
			return "Linux", conf
		case win == 65535:
			return "BSD/macOS", 0.6
		default:
			return "Linux/Unix", 0.5
		}
	case 128:
		switch {
		case win == 8192 || win == 64240 || win == 65535:
			return "Windows", 0.75
		default:
			return "Windows", 0.6
		}
	case 255:
		return "Network device / Solaris", 0.6
	case 32:
		return "Legacy Windows", 0.5
	default:
		return "unknown", 0.2
	}
}
