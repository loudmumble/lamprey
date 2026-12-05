//go:build linux

package capture

import (
	"context"
	"fmt"
	"sync"

	"github.com/google/gopacket/pcapgo"
	"golang.org/x/net/bpf"
)

// StartLiveCapture starts a live capture on the specified interface using a raw
// AF_PACKET socket (pcapgo.NewEthernetHandle, pure Go — no libpcap) and invokes
// callback for each parsed packet until the process is stopped. Linux-only.
func (pc *PacketCapture) StartLiveCapture(iface string, callback func(*ParsedPacket)) error {
	return pc.StartLiveCaptureCtx(context.Background(), iface, func(p *ParsedPacket) bool {
		callback(p)
		return true
	})
}

// StartLiveCaptureCtx is a stoppable live capture (no kernel filter).
func (pc *PacketCapture) StartLiveCaptureCtx(ctx context.Context, iface string, cb func(*ParsedPacket) bool) error {
	return pc.StartLiveCaptureCtxBPF(ctx, iface, nil, cb)
}

// StartLiveCaptureCtxBPF is a stoppable live capture that, when prog is
// non-empty, attaches a classic BPF program to the socket for in-kernel
// filtering (high performance — non-matching packets never cross to userspace).
// Linux-only.
func (pc *PacketCapture) StartLiveCaptureCtxBPF(ctx context.Context, iface string, prog []bpf.RawInstruction, cb func(*ParsedPacket) bool) error {
	handle, err := pcapgo.NewEthernetHandle(iface)
	if err != nil {
		return fmt.Errorf("open interface %s: %w", iface, err)
	}

	var closeOnce sync.Once
	closeHandle := func() {
		closeOnce.Do(func() { handle.Close() })
	}
	defer closeHandle()

	if len(prog) > 0 {
		if err := handle.SetBPF(prog); err != nil {
			return fmt.Errorf("attach BPF filter: %w", err)
		}
	}

	// Close the socket when ctx is cancelled so ReadPacketData unblocks
	// cleanly without leaking a background reader goroutine.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			closeHandle()
		case <-done:
		}
	}()

	for {
		data, ci, err := handle.ReadPacketData()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		ts := float64(ci.Timestamp.UnixNano()) / 1_000_000_000.0
		parsed := pc.parsePacket(data, ts)
		if !cb(parsed) {
			return nil
		}
	}
}
