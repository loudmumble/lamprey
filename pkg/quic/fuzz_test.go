package quic

import "testing"

func FuzzParseLongHeader(f *testing.F) {
	f.Add([]byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0})
	f.Add([]byte{0xc0, 0x6b, 0x33, 0x43, 0xcf, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseLongHeader(data) })
}
