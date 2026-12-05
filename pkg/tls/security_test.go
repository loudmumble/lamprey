package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseCertificateAfterServerHelloAndECDSANotWeak(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ecdsa.example.com"},
		Issuer:       pkix.Name{CommonName: "Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		DNSNames:     []string{"ecdsa.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	// Build a realistic TLS 1.2 server flight: ServerHello record followed by Certificate record
	shBody := u16b(0x0303)
	shBody = append(shBody, make([]byte, 32)...)
	shBody = append(shBody, 0x00)
	shBody = append(shBody, u16b(0xc02b)...)
	shBody = append(shBody, 0x00)
	shHS := append([]byte{handshakeServer, 0, byte(len(shBody) >> 8), byte(len(shBody))}, shBody...)
	shRec := append([]byte{recordHandshake, 0x03, 0x03, byte(len(shHS) >> 8), byte(len(shHS))}, shHS...)

	flight := append(shRec, certMessage(der)...)
	info, err := ParseCertificate(flight)
	if err != nil {
		t.Fatalf("ParseCertificate failed on ServerHello+Certificate stream: %v", err)
	}
	if info.PublicKeyBits != 256 {
		t.Errorf("expected 256-bit ECDSA key, got %d", info.PublicKeyBits)
	}
	for _, w := range info.Warnings {
		if strings.Contains(w, "weak public key") {
			t.Errorf("ECDSA P-256 cert should not be flagged as weak: %v", info.Warnings)
		}
	}
}
