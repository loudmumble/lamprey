package tls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// certMessage wraps DER cert bytes in a TLS Certificate handshake record.
func certMessage(der []byte) []byte {
	certEntry := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
	listLen := len(certEntry)
	body := append([]byte{byte(listLen >> 16), byte(listLen >> 8), byte(listLen)}, certEntry...)
	hs := append([]byte{handshakeCertificate, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{recordHandshake, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

func makeCert(t *testing.T, bits int, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		Issuer:       pkix.Name{CommonName: "test.example.com"}, // self-signed
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     []string{"test.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParseCertificateWarnings(t *testing.T) {
	// Weak (1024-bit) + self-signed + expired -> multiple warnings.
	der := makeCert(t, 1024, time.Now().Add(-time.Hour))
	info, err := ParseCertificate(certMessage(der))
	if err != nil {
		t.Fatal(err)
	}
	if !info.SelfSigned {
		t.Error("expected self-signed")
	}
	if !info.Expired {
		t.Error("expected expired")
	}
	if info.PublicKeyBits != 1024 {
		t.Errorf("expected 1024-bit key, got %d", info.PublicKeyBits)
	}
	if len(info.Warnings) < 3 {
		t.Errorf("expected >=3 warnings, got %v", info.Warnings)
	}
}

func TestParseCertificateHealthy(t *testing.T) {
	der := makeCert(t, 2048, time.Now().Add(365*24*time.Hour))
	info, err := ParseCertificate(certMessage(der))
	if err != nil {
		t.Fatal(err)
	}
	if info.Expired {
		t.Error("should not be expired")
	}
	if info.PublicKeyBits != 2048 {
		t.Errorf("expected 2048-bit, got %d", info.PublicKeyBits)
	}
	for _, w := range info.Warnings {
		if w == "certificate expired or not yet valid" {
			t.Error("unexpected expiry warning")
		}
	}
}
