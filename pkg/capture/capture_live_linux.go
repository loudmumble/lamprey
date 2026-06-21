//go:build linux

package capture

import (
	"context"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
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
	defer handle.Close()

	if len(prog) > 0 {
		if err := handle.SetBPF(prog); err != nil {
			return fmt.Errorf("attach BPF filter: %w", err)
		}
	}

	src := gopacket.NewPacketSource(handle, layers.LayerTypeEthernet)
	packets := src.Packets()
	for {
		select {
		case <-ctx.Done():
			return nil
		case packet, ok := <-packets:
			if !ok {
				return nil
			}
			ts := float64(packet.Metadata().Timestamp.UnixNano()) / 1_000_000_000.0
			parsed := pc.parsePacket(packet.Data(), ts)
			if !cb(parsed) {
				return nil
			}
		}
	}
}
