package detector

import "testing"

func FuzzScanPayload(f *testing.F) {
	f.Add([]byte("USER admin\r\nPASS hunter2\r\n"))
	f.Add([]byte("Authorization: Basic YWRtaW46cGFzcw==\r\n"))
	f.Add([]byte("-----BEGIN RSA PRIVATE KEY-----\nMIIE"))
	f.Add([]byte("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"))
	d := NewCredentialDetector(true)
	f.Fuzz(func(t *testing.T, data []byte) { _ = d.ScanPayload(data) })
}
