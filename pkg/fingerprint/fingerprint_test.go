package fingerprint

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func syn(win, mss, wscale int) *capture.TCPHeader {
	return &capture.TCPHeader{Flags: capture.TCPSyn, WindowSize: win, MSS: mss, WindowScale: wscale}
}

func TestLinuxFingerprint(t *testing.T) {
	r := FromSYN(syn(29200, 1460, 7), 64)
	if r == nil || r.OS != "Linux" {
		t.Errorf("expected Linux, got %+v", r)
	}
	if r.InitialTTL != 64 {
		t.Errorf("expected initial TTL 64, got %d", r.InitialTTL)
	}
	if r.Signature != "64:29200:1460:7" {
		t.Errorf("signature wrong: %s", r.Signature)
	}
}

func TestWindowsFingerprint(t *testing.T) {
	r := FromSYN(syn(8192, 1460, 8), 120) // TTL 120 normalizes to 128
	if r == nil || r.OS != "Windows" {
		t.Errorf("expected Windows, got %+v", r)
	}
	if r.InitialTTL != 128 {
		t.Errorf("expected initial TTL 128, got %d", r.InitialTTL)
	}
}

func TestNonSynReturnsNil(t *testing.T) {
	h := &capture.TCPHeader{Flags: capture.TCPAck}
	if FromSYN(h, 64) != nil {
		t.Error("non-SYN should return nil")
	}
}

func TestNetworkDevice(t *testing.T) {
	r := FromSYN(syn(4128, 536, -1), 250) // normalizes to 255
	if r == nil || r.InitialTTL != 255 {
		t.Errorf("expected initial TTL 255, got %+v", r)
	}
}
