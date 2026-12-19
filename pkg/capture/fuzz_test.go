package capture

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// minimalPcap returns a classic pcap with one Ethernet/IPv4/TCP packet.
func minimalPcap() []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, []uint32{0xa1b2c3d4})
	binary.Write(&b, binary.LittleEndian, []uint16{2, 4})
	binary.Write(&b, binary.LittleEndian, []uint32{0, 0, 65535, 1})
	frame := append([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00},
		0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
		0x1f, 0x90, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0,
		'h', 'e', 'l', 'l')
	binary.Write(&b, binary.LittleEndian, []uint32{1, 0, uint32(len(frame)), uint32(len(frame))})
	b.Write(frame)
	return b.Bytes()
}

// FuzzStreamPackets feeds arbitrary bytes to the pcap/pcapng reader: it must
// return an error or packets, never panic or hang.
func FuzzStreamPackets(f *testing.F) {
	f.Add(minimalPcap())
	f.Add([]byte{0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a})
	f.Fuzz(func(t *testing.T, data []byte) {
		pc := NewPacketCapture()
		n := 0
		_ = pc.StreamPackets(bytes.NewReader(data), func(p *ParsedPacket) error {
			_ = pc.PacketSummary(p)
			_, _, _ = p.L4Ports()
			n++
			return nil
		})
	})
}

// FuzzParsePacket exercises the layer 2-4 parsers on a single raw frame.
func FuzzParsePacket(f *testing.F) {
	f.Add(minimalPcap()[40:])
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x86, 0xdd, 0x60, 0, 0, 0, 0, 8, 0, 64})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		pc := NewPacketCapture()
		if p := pc.parsePacket(data, 1); p != nil {
			_ = pc.PacketSummary(p)
		}
	})
}
