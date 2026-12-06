// Package quic provides passive, pure-Go QUIC (RFC 9000 / RFC 9369) long-header
// detection for identifying QUIC Initial/Handshake/0-RTT/Retry packets without
// decryption or CGO.
package quic

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// Known QUIC version numbers.
const (
	Version1 uint32 = 0x00000001 // RFC 9000
	Version2 uint32 = 0x6b3343cf // RFC 9369
)

// PacketHeader summarizes a QUIC long-header packet.
type PacketHeader struct {
	Version    uint32
	PacketType string // "Initial", "0-RTT", "Handshake", "Retry", "VersionNegotiation"
	DCID       string
	SCID       string
}

// VersionName returns a human-readable version string.
func (h *PacketHeader) VersionName() string {
	switch h.Version {
	case Version1:
		return "QUICv1"
	case Version2:
		return "QUICv2"
	case 0:
		return "VersionNegotiation"
	default:
		if h.Version&0xffffff00 == 0xff000000 {
			return fmt.Sprintf("draft-%d", h.Version&0xff)
		}
		return fmt.Sprintf("0x%08x", h.Version)
	}
}

// ParseLongHeader detects and parses a QUIC long-header packet from UDP payload.
// Returns (header, true) if payload is a plausible QUIC long-header packet.
func ParseLongHeader(payload []byte) (*PacketHeader, bool) {
	// Minimum QUIC long header: 1 (flags) + 4 (version) + 1 (dcid len) + 1 (scid len) = 7 bytes.
	if len(payload) < 7 {
		return nil, false
	}
	flags := payload[0]
	// Bit 7 (0x80) = Header Form (1 = Long Header); Bit 6 (0x40) = Fixed Bit (1 for v1/v2).
	if flags&0x80 == 0 {
		return nil, false
	}
	ver := binary.BigEndian.Uint32(payload[1:5])
	if !isKnownVersion(ver) {
		return nil, false
	}
	if ver != 0 && flags&0x40 == 0 {
		return nil, false
	}

	dcidLen := int(payload[5])
	if dcidLen > 20 || 6+dcidLen >= len(payload) {
		return nil, false
	}
	dcid := payload[6 : 6+dcidLen]
	scidOff := 6 + dcidLen
	scidLen := int(payload[scidOff])
	if scidLen > 20 || scidOff+1+scidLen > len(payload) {
		return nil, false
	}
	scid := payload[scidOff+1 : scidOff+1+scidLen]

	pktType := decodePacketType(ver, (flags>>4)&0x03)
	return &PacketHeader{
		Version:    ver,
		PacketType: pktType,
		DCID:       hex.EncodeToString(dcid),
		SCID:       hex.EncodeToString(scid),
	}, true
}

func isKnownVersion(v uint32) bool {
	if v == 0 || v == Version1 || v == Version2 {
		return true
	}
	// IETF QUIC drafts: 0xff000000..0xff0000ff
	if v&0xffffff00 == 0xff000000 && (v&0xff) >= 17 {
		return true
	}
	return false
}

func decodePacketType(ver uint32, raw uint8) string {
	if ver == 0 {
		return "VersionNegotiation"
	}
	if ver == Version2 {
		// RFC 9369 swaps packet type bits compared to v1
		switch raw {
		case 0:
			return "Retry"
		case 1:
			return "Initial"
		case 2:
			return "0-RTT"
		case 3:
			return "Handshake"
		}
	}
	switch raw {
	case 0:
		return "Initial"
	case 1:
		return "0-RTT"
	case 2:
		return "Handshake"
	case 3:
		return "Retry"
	}
	return "Unknown"
}
