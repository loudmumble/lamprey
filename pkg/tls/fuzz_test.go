package tls

import "testing"

var tlsSeeds = [][]byte{
	{0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03},
	{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00},
	{0x16, 0x03, 0x03, 0x00, 0x07, 0x0b, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00},
}

func FuzzParseClientHello(f *testing.F) {
	for _, s := range tlsSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if IsHandshake(data) {
			if ch, err := ParseClientHello(data); err == nil && ch != nil {
				_ = ch.JA3()
				_ = ch.JA4()
			}
		}
	})
}

func FuzzParseServerHello(f *testing.F) {
	for _, s := range tlsSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseServerHello(data) })
}

func FuzzParseCertificate(f *testing.F) {
	for _, s := range tlsSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseCertificate(data) })
}
