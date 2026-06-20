package dns

import (
	"strings"
	"testing"
)

// buildQuery encodes a minimal DNS query for the given name and qtype.
func buildQuery(name string, qtype int) []byte {
	msg := []byte{
		0x12, 0x34, // ID
		0x01, 0x00, // flags: standard query, RD
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, []byte(label)...)
	}
	msg = append(msg, 0x00)                     // root
	msg = append(msg, byte(qtype>>8), byte(qtype)) // QTYPE
	msg = append(msg, 0x00, 0x01)               // QCLASS IN
	return msg
}

func TestParseSimpleQuery(t *testing.T) {
	m, err := Parse(buildQuery("example.com", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0x1234 {
		t.Errorf("id wrong: %x", m.ID)
	}
	if m.Response {
		t.Error("expected query, not response")
	}
	if len(m.Questions) != 1 {
		t.Fatalf("expected 1 question, got %d", len(m.Questions))
	}
	if m.Questions[0].Name != "example.com" || m.Questions[0].QType != TypeA {
		t.Errorf("question wrong: %+v", m.Questions[0])
	}
}

func TestParseTooShort(t *testing.T) {
	if _, err := Parse([]byte{1, 2, 3}); err == nil {
		t.Error("expected error for short message")
	}
}

func TestNamePointerLoopSafe(t *testing.T) {
	// Header + a question whose name is a pointer to itself (offset 12).
	msg := []byte{
		0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C, // pointer to offset 12 (itself) -> loop
	}
	// Must terminate without hanging and return an error.
	if _, err := Parse(msg); err == nil {
		t.Error("expected error on pointer loop")
	}
}

func TestLegitimateDomainNotFlagged(t *testing.T) {
	d := NewDetector()
	for _, name := range []string{"google.com", "www.microsoft.com", "api.github.com", "mail.example.org"} {
		m, _ := Parse(buildQuery(name, TypeA))
		if f := d.Inspect(m); len(f) != 0 {
			t.Errorf("false positive on %q: %+v", name, f)
		}
	}
}

func TestTunnelingDetected(t *testing.T) {
	d := NewDetector()
	// iodine/dnscat-style: long high-entropy label under a base domain.
	name := "k7x2m9q4z1p8w3r6t5y0n2v8b4h7j3l9aq2ws5ed8rf4tg.tunnel.example.com"
	m, _ := Parse(buildQuery(name, TypeTXT))
	findings := d.Inspect(m)
	found := false
	for _, f := range findings {
		if f.Type == FindingTunneling {
			found = true
		}
	}
	if !found {
		t.Errorf("expected tunneling finding for %q, got %+v", name, findings)
	}
}

func TestDGADetected(t *testing.T) {
	d := NewDetector()
	// Classic DGA-style domain: high entropy, few vowels.
	name := "kq3zxwvbnmlkjhgf.com"
	m, _ := Parse(buildQuery(name, TypeA))
	findings := d.Inspect(m)
	found := false
	for _, f := range findings {
		if f.Type == FindingDGA {
			found = true
		}
	}
	if !found {
		t.Errorf("expected DGA finding for %q, got %+v", name, findings)
	}
}

func TestShannonEntropy(t *testing.T) {
	if e := ShannonEntropy("aaaa"); e != 0 {
		t.Errorf("uniform string should have 0 entropy, got %f", e)
	}
	if e := ShannonEntropy("abcd"); e <= 1.9 || e > 2.0 {
		t.Errorf("4 distinct chars should be ~2.0 bits, got %f", e)
	}
}

func TestParseAnswersARecord(t *testing.T) {
	// Response: question example.com A, answer A 1.2.3.4 via name pointer.
	msg := []byte{
		0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
	}
	for _, l := range []string{"example", "com"} {
		msg = append(msg, byte(len(l)))
		msg = append(msg, []byte(l)...)
	}
	msg = append(msg, 0x00, 0x00, 0x01, 0x00, 0x01) // qtype A, class IN
	// answer
	msg = append(msg, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x04, 1, 2, 3, 4)

	m, err := Parse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Response {
		t.Error("expected response")
	}
	if len(m.Answers) != 1 || m.Answers[0].Value != "1.2.3.4" {
		t.Fatalf("answer wrong: %+v", m.Answers)
	}
	ips := m.ResolvedIPs()
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Errorf("ResolvedIPs wrong: %v", ips)
	}
}

func TestNXDomain(t *testing.T) {
	msg := []byte{0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, l := range []string{"nope", "invalid"} {
		msg = append(msg, byte(len(l)))
		msg = append(msg, []byte(l)...)
	}
	msg = append(msg, 0x00, 0x00, 0x01, 0x00, 0x01)
	m, _ := Parse(msg)
	if !m.IsNXDomain() {
		t.Errorf("expected NXDOMAIN, rcode=%d", m.RCode)
	}
}
