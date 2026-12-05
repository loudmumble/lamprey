package detector

import (
	"strings"
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func TestRedactionNeverLeaksShortOrOffsetZeroSecrets(t *testing.T) {
	d := NewCredentialDetector(true)
	// 3-char password at offset 0 must be completely masked in both MatchedValue and Context
	f := d.ScanPayload([]byte("pwd=xyz"))
	if len(f) == 0 {
		t.Fatal("expected password finding")
	}
	if strings.Contains(f[0].MatchedValue, "xyz") || strings.Contains(f[0].Context, "xyz") {
		t.Errorf("short secret leaked! value=%q context=%q", f[0].MatchedValue, f[0].Context)
	}

	// AWS key at offset 0 must not leak more than 4 chars in Context
	aws := "AKIAIOSFODNN7EXAMPLE"
	f2 := d.ScanPayload([]byte(aws))
	if len(f2) == 0 {
		t.Fatal("expected AWS key finding")
	}
	if strings.Contains(f2[0].Context, "IOSFODNN7") {
		t.Errorf("AWS key leaked in Context: %q", f2[0].Context)
	}

	// Non-first cookie session must be detected
	f3 := d.ScanPayload([]byte("Cookie: theme=dark; session=abcdef1234567890"))
	foundCookie := false
	for _, x := range f3 {
		if x.CredentialType == TypeCookieSession {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Error("expected non-first session cookie to be detected")
	}

	// Credential-less DB URI with @ in query must NOT match
	if f4 := d.ScanPayload([]byte("postgres://db.local:5432/app?email=a@b.com")); len(f4) != 0 {
		t.Errorf("false positive on credential-less DB URI: %+v", f4)
	}

	// UDP packet ports must be populated
	udpPkt := &capture.ParsedPacket{
		IP:      &capture.IPHeader{SrcIP: "10.0.0.1", DstIP: "10.0.0.2"},
		UDP:     &capture.UDPHeader{SrcPort: 50000, DstPort: 514},
		Payload: []byte("password=supersecret"),
	}
	uf := d.ScanPacket(udpPkt)
	if len(uf) == 0 || uf[0].SrcPort != 50000 || uf[0].DstPort != 514 {
		t.Errorf("expected UDP ports 50000->514 on finding, got %+v", uf)
	}
}
