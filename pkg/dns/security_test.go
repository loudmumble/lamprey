package dns

import (
	"testing"
)

func TestReadNamePointerLoopAndReservedBits(t *testing.T) {
	// Self-referencing pointer at offset 0 -> 0xC0 0x00
	if _, _, err := readName([]byte{0xC0, 0x00}, 0); err == nil {
		t.Error("expected error for self-referencing DNS pointer loop")
	}

	// 63-byte label looping back to itself (amplification attempt)
	pkt := make([]byte, 66)
	pkt[0] = 63
	for i := 1; i <= 63; i++ {
		pkt[i] = 'a'
	}
	pkt[64] = 0xC0
	pkt[65] = 0x00
	if _, _, err := readName(pkt, 0); err == nil {
		t.Error("expected error for DNS name amplification loop >255 bytes")
	}

	// Reserved label bits (0x40..0xBF)
	if _, _, err := readName([]byte{0x41, 'a', 0x00}, 0); err == nil {
		t.Error("expected error for reserved DNS label bits 01")
	}
}
