package detector

import (
	"strings"
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func TestRedactLongString(t *testing.T) {
	result := Redact("mysupersecretpassword", 4)
	if !strings.HasPrefix(result, "mysu") {
		t.Errorf("expected prefix 'mysu', got %q", result)
	}
	if !strings.Contains(result, "****") {
		t.Errorf("expected stars in redacted output, got %q", result)
	}
}

func TestRedactShortString(t *testing.T) {
	result := Redact("abc", 4)
	if result != "***" {
		t.Errorf("expected short secret fully masked '***', got %q", result)
	}
}

func TestRedactExactLength(t *testing.T) {
	result := Redact("abcd", 4)
	if result != "****" {
		t.Errorf("expected exact-length secret fully masked '****', got %q", result)
	}
}

func TestRedactMaxStars(t *testing.T) {
	// A very long string should cap at 12 stars
	result := Redact("a]very-long-secret-that-is-more-than-16-chars", 4)
	stars := strings.Count(result, "*")
	if stars > 12 {
		t.Errorf("expected at most 12 stars, got %d", stars)
	}
}

func TestDetectPassword(t *testing.T) {
	d := NewCredentialDetector(false)
	findings := d.ScanPayload([]byte("password=mysecret123"))
	if len(findings) == 0 {
		t.Fatal("expected to find password")
	}
	if findings[0].CredentialType != TypePassword {
		t.Errorf("expected password type, got %s", findings[0].CredentialType)
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("expected critical severity, got %s", findings[0].Severity)
	}
}

func TestDetectBearerToken(t *testing.T) {
	d := NewCredentialDetector(false)
	findings := d.ScanPayload([]byte("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.test"))
	if len(findings) == 0 {
		t.Fatal("expected to find bearer token")
	}
	found := false
	for _, f := range findings {
		if f.CredentialType == TypeBearerToken {
			found = true
		}
	}
	if !found {
		t.Error("expected bearer_token type")
	}
}

func TestDetectBasicAuth(t *testing.T) {
	d := NewCredentialDetector(false)
	findings := d.ScanPayload([]byte("Authorization: Basic dXNlcjpwYXNz"))
	if len(findings) == 0 {
		t.Fatal("expected to find basic auth")
	}
	found := false
	for _, f := range findings {
		if f.CredentialType == TypeBasicAuth {
			found = true
		}
	}
	if !found {
		t.Error("expected basic_auth type")
	}
}

func TestDetectAWSKey(t *testing.T) {
	d := NewCredentialDetector(false)
	findings := d.ScanPayload([]byte("aws_key=AKIAIOSFODNN7EXAMPLE"))
	if len(findings) == 0 {
		t.Fatal("expected to find AWS key")
	}
	found := false
	for _, f := range findings {
		if f.CredentialType == TypeAWSKey {
			found = true
		}
	}
	if !found {
		t.Error("expected aws_key type")
	}
}

func TestDetectDatabaseURI(t *testing.T) {
	d := NewCredentialDetector(false)
	findings := d.ScanPayload([]byte("postgres://user:pass@host:5432/db"))
	if len(findings) == 0 {
		t.Fatal("expected to find database URI")
	}
	found := false
	for _, f := range findings {
		if f.CredentialType == TypeDatabaseURI {
			found = true
		}
	}
	if !found {
		t.Error("expected database_uri type")
	}
}

func TestCleanPayloadNoFindings(t *testing.T) {
	d := NewCredentialDetector(false)
	findings := d.ScanPayload([]byte("This is a normal HTTP response with no credentials"))
	if len(findings) != 0 {
		t.Errorf("expected no findings, got %d", len(findings))
	}
}

func TestScanPacketWithIPInfo(t *testing.T) {
	pkt := &capture.ParsedPacket{
		Timestamp: 1234.5,
		IP:        &capture.IPHeader{SrcIP: "192.168.1.10", DstIP: "10.0.0.1"},
		TCP:       &capture.TCPHeader{SrcPort: 54321, DstPort: 80},
		Payload:   []byte("password=hunter2"),
	}
	d := NewCredentialDetector(false)
	findings := d.ScanPacket(pkt)
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	if findings[0].SrcIP != "192.168.1.10" {
		t.Errorf("SrcIP = %s", findings[0].SrcIP)
	}
	if findings[0].DstIP != "10.0.0.1" {
		t.Errorf("DstIP = %s", findings[0].DstIP)
	}
	if findings[0].SrcPort != 54321 {
		t.Errorf("SrcPort = %d", findings[0].SrcPort)
	}
	if findings[0].DstPort != 80 {
		t.Errorf("DstPort = %d", findings[0].DstPort)
	}
	if findings[0].Timestamp != 1234.5 {
		t.Errorf("Timestamp = %f", findings[0].Timestamp)
	}
}

func TestScanPacketNoPayload(t *testing.T) {
	pkt := &capture.ParsedPacket{
		Timestamp: 1234.5,
		IP:        &capture.IPHeader{SrcIP: "192.168.1.10", DstIP: "10.0.0.1"},
		TCP:       &capture.TCPHeader{SrcPort: 54321, DstPort: 80},
		Payload:   nil,
	}
	d := NewCredentialDetector(false)
	findings := d.ScanPacket(pkt)
	if findings != nil {
		t.Errorf("expected nil for no payload, got %v", findings)
	}
}

func TestScanMany(t *testing.T) {
	packets := []*capture.ParsedPacket{
		{Timestamp: 1000.0, IP: &capture.IPHeader{SrcIP: "1.1.1.1", DstIP: "2.2.2.2"}, TCP: &capture.TCPHeader{SrcPort: 111, DstPort: 80}, Payload: []byte("password=secret1")},
		{Timestamp: 1001.0, IP: &capture.IPHeader{SrcIP: "1.1.1.1", DstIP: "2.2.2.2"}, TCP: &capture.TCPHeader{SrcPort: 222, DstPort: 80}, Payload: []byte("no creds here")},
		{Timestamp: 1002.0, IP: &capture.IPHeader{SrcIP: "1.1.1.1", DstIP: "2.2.2.2"}, TCP: &capture.TCPHeader{SrcPort: 333, DstPort: 80}, Payload: []byte("password=secret2")},
	}
	d := NewCredentialDetector(false)
	findings := d.ScanMany(packets)
	if len(findings) < 2 {
		t.Errorf("expected at least 2 findings, got %d", len(findings))
	}
}

func TestAccumulationAndClear(t *testing.T) {
	d := NewCredentialDetector(false)
	d.ScanPayload([]byte("password=secret1"))
	pkt := &capture.ParsedPacket{Payload: []byte("password=secret2")}
	d.ScanPacket(pkt)

	all := d.GetFindings()
	if len(all) < 1 {
		t.Errorf("expected accumulated findings, got %d", len(all))
	}

	d.Clear()
	if len(d.Findings) != 0 {
		t.Errorf("expected cleared findings, got %d", len(d.Findings))
	}
}

func TestStats(t *testing.T) {
	d := NewCredentialDetector(false)
	pkt1 := &capture.ParsedPacket{Payload: []byte("password=secret1")}
	pkt2 := &capture.ParsedPacket{Payload: []byte("Authorization: Bearer eyJtoken123")}
	d.ScanPacket(pkt1)
	d.ScanPacket(pkt2)

	stats := d.Stats()
	total, ok := stats["total"].(int)
	if !ok || total < 2 {
		t.Errorf("expected total >= 2, got %v", stats["total"])
	}
	byType, ok := stats["by_type"].(map[string]int)
	if !ok {
		t.Fatal("expected by_type map")
	}
	if byType["password"] < 1 {
		t.Error("expected password in by_type")
	}
}

func TestRedactEnabled(t *testing.T) {
	d := NewCredentialDetector(true) // redact enabled
	findings := d.ScanPayload([]byte("password=mysupersecretvalue"))
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	// The matched value should be redacted
	if !strings.Contains(findings[0].MatchedValue, "****") {
		t.Errorf("expected redacted value, got %q", findings[0].MatchedValue)
	}
}

func TestRedactDisabled(t *testing.T) {
	d := NewCredentialDetector(false) // redact disabled
	findings := d.ScanPayload([]byte("password=mysupersecretvalue"))
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	if strings.Contains(findings[0].MatchedValue, "****") {
		t.Errorf("expected unredacted value, got %q", findings[0].MatchedValue)
	}
}

func TestFindingSummary(t *testing.T) {
	f := &CredentialFinding{
		CredentialType: TypePassword,
		Severity:       SeverityCritical,
		MatchedValue:   "mysecretpassword",
		SrcIP:          "1.1.1.1",
		SrcPort:        54321,
		DstIP:          "2.2.2.2",
		DstPort:        80,
	}
	s := f.Summary()
	if s["type"] != "password" {
		t.Errorf("expected type=password, got %v", s["type"])
	}
	if s["severity"] != "critical" {
		t.Errorf("expected severity=critical, got %v", s["severity"])
	}
	// value_hint should be truncated
	hint := s["value_hint"].(string)
	if !strings.HasSuffix(hint, "...") {
		t.Errorf("expected truncated value_hint, got %q", hint)
	}
}

func TestCleartextProtocolLogins(t *testing.T) {
	d := NewCredentialDetector(false)
	cases := map[string]string{
		"ftp/pop3":        "USER alice\r\nPASS Tr0ub4dor&3\r\n",
		"imap login":      "a001 LOGIN alice \"hunter2!\"\r\n",
		"imap alpha tag":  "A LOGIN alice secret123\r\n",
		"smtp auth plain": "AUTH PLAIN AGFsaWNlAGh1bnRlcjI=\r\n",
		"imap auth plain": "a002 AUTHENTICATE PLAIN AGFsaWNlAGh1bnRlcjI=\r\n",
	}
	for name, payload := range cases {
		found := false
		for _, f := range d.ScanPayload([]byte(payload)) {
			if f.CredentialType == TypePassword {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: expected a password finding in %q", name, payload)
		}
	}
	// Prose that merely mentions the commands must not match.
	for _, benign := range []string{"Please pass the salt", "the LOGIN page is at /login", "we use AUTH PLAIN in tests"} {
		for _, f := range d.ScanPayload([]byte(benign)) {
			if f.CredentialType == TypePassword {
				t.Errorf("false positive on %q: %+v", benign, f)
			}
		}
	}
}

// A long password must be redacted in full: no characters past a capture
// length cap may leak into the context window.
func TestLongCleartextPasswordFullyRedacted(t *testing.T) {
	d := NewCredentialDetector(true)
	secret := strings.Repeat("A", 128) + strings.Repeat("B", 20)
	for _, f := range d.ScanPayload([]byte("PASS " + secret + "\r\n")) {
		if strings.Contains(f.Context, "BBBB") || strings.Contains(f.MatchedValue, "BBBB") {
			t.Fatalf("unredacted password tail leaked: %+v", f)
		}
	}
}
