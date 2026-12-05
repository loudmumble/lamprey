package quic

import (
	"encoding/binary"
	"testing"
)

func TestParseQUICv1Andv2Initial(t *testing.T) {
	// Build a QUIC v1 Initial long-header packet:
	// flags = 0xC0 (Long Header=1, Fixed=1, Type=Initial(00)), version=1, dcid=4 bytes, scid=2 bytes
	pkt := make([]byte, 16)
	pkt[0] = 0xC0
	binary.BigEndian.PutUint32(pkt[1:5], Version1)
	pkt[5] = 4
	copy(pkt[6:10], []byte{0xde, 0xad, 0xbe, 0xef})
	pkt[10] = 2
	copy(pkt[11:13], []byte{0x01, 0x02})

	h, ok := ParseLongHeader(pkt)
	if !ok {
		t.Fatal("expected QUIC v1 Initial to parse")
	}
	if h.VersionName() != "QUICv1" || h.PacketType != "Initial" || h.DCID != "deadbeef" || h.SCID != "0102" {
		t.Errorf("unexpected QUIC header: %+v", h)
	}

	// QUIC v2 Initial has type bits = 01 (0xD0)
	pkt2 := make([]byte, 16)
	pkt2[0] = 0xD0
	binary.BigEndian.PutUint32(pkt2[1:5], Version2)
	pkt2[5] = 0
	pkt2[6] = 0
	h2, ok := ParseLongHeader(pkt2)
	if !ok || h2.VersionName() != "QUICv2" || h2.PacketType != "Initial" {
		t.Errorf("unexpected QUIC v2 header: ok=%v h=%+v", ok, h2)
	}

	// Non-QUIC UDP payload must not match
	if _, ok := ParseLongHeader([]byte("GET / HTTP/1.1")); ok {
		t.Error("HTTP payload falsely matched QUIC")
	}
}
