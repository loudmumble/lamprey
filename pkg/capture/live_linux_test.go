//go:build linux

package capture

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Cancelling the context must stop a live capture promptly even when the
// interface is silent (a blocked recvfrom is not woken by closing the socket).
func TestLiveCaptureStopsOnIdleInterface(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	// Kernel filter that accepts nothing, so the socket is guaranteed idle.
	rejectAll := []bpf.RawInstruction{{Op: 0x06, K: 0}} // ret #0
	err := NewPacketCapture().StartLiveCaptureCtxBPF(ctx, "lo", rejectAll, func(*ParsedPacket) bool { return true })
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, os.ErrPermission) || os.Geteuid() != 0 {
			t.Skipf("raw sockets unavailable: %v", err)
		}
		t.Fatalf("capture error: %v", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("capture took %v to stop after cancellation", el)
	}
}
