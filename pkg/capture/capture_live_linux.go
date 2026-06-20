//go:build linux

package capture

import (
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// StartLiveCapture starts a live capture on the specified interface using a
// raw AF_PACKET socket (pcapgo.NewEthernetHandle, pure Go — no libpcap) and
// invokes callback for each parsed packet. Linux-only.
func (pc *PacketCapture) StartLiveCapture(iface string, callback func(*ParsedPacket)) error {
	handle, err := pcapgo.NewEthernetHandle(iface)
	if err != nil {
		return fmt.Errorf("open interface %s: %w", iface, err)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, layers.LayerTypeEthernet)
	for packet := range packetSource.Packets() {
		ts := float64(packet.Metadata().Timestamp.UnixNano()) / 1_000_000_000.0
		parsed := pc.parsePacket(packet.Data(), ts)
		callback(parsed)
	}
	return nil
}
