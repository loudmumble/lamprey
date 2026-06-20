//go:build linux

package capture

import (
	"context"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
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

// StartLiveCaptureCtx is a stoppable live capture: it returns when ctx is
// cancelled, when the callback returns false, or on a capture error. Linux-only.
func (pc *PacketCapture) StartLiveCaptureCtx(ctx context.Context, iface string, cb func(*ParsedPacket) bool) error {
	handle, err := pcapgo.NewEthernetHandle(iface)
	if err != nil {
		return fmt.Errorf("open interface %s: %w", iface, err)
	}
	defer handle.Close()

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
