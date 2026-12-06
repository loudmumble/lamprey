package darkwarden

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type testPKI struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPEM     []byte
	srvCert   tls.Certificate
	clientPEM []byte
	clientKey []byte
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Darkwarden CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	issue := func(cn string, isServer bool, ttl time.Duration) ([]byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		uri, _ := url.Parse("spiffe://test/" + cn)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(ttl),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			URIs:         []*url.URL{uri},
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		return certPEM, keyPEM
	}

	sCert, sKey := issue("darkwarden-server", true, time.Hour)
	srvKP, err := tls.X509KeyPair(sCert, sKey)
	if err != nil {
		t.Fatal(err)
	}
	cCert, cKey := issue("lamprey-agent", false, time.Hour)

	return &testPKI{
		caCert: caCert, caKey: caKey, caPEM: caPEM,
		srvCert: srvKP, clientPEM: cCert, clientKey: cKey,
	}
}

func TestEnrollRenewDenylistSaveLoad(t *testing.T) {
	pki := newTestPKI(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pki.caPEM)

	mux := http.NewServeMux()
	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["join_token"] != "good-token" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(svidResponse{
			Name: "lamprey-agent",
			URI:  "spiffe://test/lamprey-agent",
			Cert: string(pki.clientPEM),
			Key:  string(pki.clientKey),
			CA:   string(pki.caPEM),
		})
	})
	mux.HandleFunc("/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client cert required", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(svidResponse{
			Name: "lamprey-agent",
			URI:  "spiffe://test/lamprey-agent",
			Cert: string(pki.clientPEM),
			Key:  string(pki.clientKey),
			CA:   string(pki.caPEM),
		})
	})
	mux.HandleFunc("/denylist", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client cert required", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"denylist":[{"name":"compromised-agent"}]}`))
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.srvCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
	}
	srv.StartTLS()
	defer srv.Close()

	ctx := context.Background()

	// Reject non-HTTPS URLs
	if _, err := Enroll(ctx, "http://127.0.0.1:8080", "good-token", pki.caPEM); err == nil {
		t.Error("expected Enroll to reject http:// URL")
	}
	// Reject bad token
	if _, err := Enroll(ctx, srv.URL, "wrong-token", pki.caPEM); err == nil {
		t.Error("expected Enroll to fail on 401")
	}

	// Successful Enroll
	svid, err := Enroll(ctx, srv.URL, "good-token", pki.caPEM)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	if svid.Name != "lamprey-agent" {
		t.Errorf("unexpected SVID name: %q", svid.Name)
	}

	// Save & Load round-trip + 0600 key permissions
	dir := filepath.Join(t.TempDir(), "svid")
	if err := svid.Save(dir); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatalf("stat key.pem: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("expected key.pem mode 0600, got %o", fi.Mode().Perm())
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Name != "lamprey-agent" || loaded.URI != "spiffe://test/lamprey-agent" {
		t.Errorf("loaded SVID metadata mismatch: name=%q uri=%q", loaded.Name, loaded.URI)
	}
	if na, err := loaded.NotAfter(); err != nil || na.Before(time.Now()) {
		t.Errorf("unexpected NotAfter: %v err=%v", na, err)
	}

	// mTLS Renew
	renewed, err := Renew(ctx, srv.URL, loaded)
	if err != nil {
		t.Fatalf("Renew failed: %v", err)
	}
	if renewed.Name != "lamprey-agent" {
		t.Errorf("unexpected renewed name: %q", renewed.Name)
	}

	// mTLS Denylist
	list, err := Denylist(ctx, srv.URL, loaded)
	if err != nil {
		t.Fatalf("Denylist failed: %v", err)
	}
	if len(list) != 1 || list[0] != "compromised-agent" {
		t.Errorf("unexpected denylist: %v", list)
	}

	// AutoRenew respects context cancellation
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := AutoRenew(cctx, srv.URL, dir, loaded, 10*time.Millisecond, nil); err == nil {
		t.Error("expected AutoRenew to return context error on cancel")
	}

	// TLSConfigAutoRenew loads existing SVID
	tctx, tcancel := context.WithCancel(ctx)
	defer tcancel()
	tlsCfg, err := TLSConfigAutoRenew(tctx, srv.URL, dir, "", nil)
	if err != nil {
		t.Fatalf("TLSConfigAutoRenew failed: %v", err)
	}
	if cert, err := tlsCfg.GetCertificate(nil); err != nil || cert == nil {
		t.Errorf("GetCertificate failed: cert=%v err=%v", cert, err)
	}
}

func TestDarkwardenRejectsRedirect(t *testing.T) {
	pki := newTestPKI(t)
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "https://example.com/evil", http.StatusFound)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	if _, err := Enroll(context.Background(), srv.URL, "tok", pki.caPEM); err == nil {
		t.Fatal("expected Enroll to reject HTTP redirect")
	}
	if hits.Load() != 1 {
		t.Errorf("expected exactly 1 request before redirect block, got %d", hits.Load())
	}
}
