package tlsdecrypt

import (
	"bytes"
	"testing"
)

func FuzzIterRecords(f *testing.F) {
	f.Add([]byte{0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb, 0x16, 0x03})
	f.Fuzz(func(t *testing.T, data []byte) { _ = IterRecords(data) })
}

func FuzzParseKeyLog(f *testing.F) {
	f.Add([]byte("CLIENT_RANDOM 00 11\n# comment\nCLIENT_TRAFFIC_SECRET_0 aa bb\n"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseKeyLog(bytes.NewReader(data)) })
}
