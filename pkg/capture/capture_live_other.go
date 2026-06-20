//go:build !linux

package capture

import (
	"context"
	"fmt"
	"runtime"
)

// StartLiveCapture is unsupported on non-Linux platforms because the pure-Go
// raw-socket backend (AF_PACKET) is Linux-only. PCAP/PCAPNG file analysis works
// on every platform.
func (pc *PacketCapture) StartLiveCapture(iface string, callback func(*ParsedPacket)) error {
	return fmt.Errorf("live capture is not supported on %s; use PCAP file analysis instead", runtime.GOOS)
}

// StartLiveCaptureCtx is unsupported on non-Linux platforms.
func (pc *PacketCapture) StartLiveCaptureCtx(ctx context.Context, iface string, cb func(*ParsedPacket) bool) error {
	return fmt.Errorf("live capture is not supported on %s; use PCAP file analysis instead", runtime.GOOS)
}
