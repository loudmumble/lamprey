package tlsdecrypt

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// recordConn tees everything this side writes into buf (the bytes it sends).
type recordConn struct {
	net.Conn
	mu  sync.Mutex
	buf *bytes.Buffer
}

func (r *recordConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.buf.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recordConn) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf.Bytes()...)
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// runExchange performs a TLS handshake + app-data exchange over loopback,
// returning the captured client->server bytes, server->client bytes, and keylog.
func runExchange(t *testing.T, version uint16, suite uint16, clientMsg, serverMsg string) (cliBytes, srvBytes, keylog []byte) {
	t.Helper()
	cert := testCert(t)
	var keylogBuf bytes.Buffer
	var klMu sync.Mutex
	safeKeylog := writerFunc(func(p []byte) (int, error) {
		klMu.Lock()
		defer klMu.Unlock()
		return keylogBuf.Write(p)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var srvRec, cliRec *recordConn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		srvRec = &recordConn{Conn: raw, buf: &bytes.Buffer{}}
		cfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   version, MaxVersion: version,
			CipherSuites: []uint16{suite},
		}
		s := tls.Server(srvRec, cfg)
		defer s.Close()
		b := make([]byte, 256)
		n, _ := s.Read(b)
		_ = n
		s.Write([]byte(serverMsg))
		time.Sleep(50 * time.Millisecond)
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cliRec = &recordConn{Conn: raw, buf: &bytes.Buffer{}}
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         version, MaxVersion: version,
		CipherSuites: []uint16{suite},
		KeyLogWriter: safeKeylog,
		ServerName:   "localhost",
	}
	c := tls.Client(cliRec, cfg)
	if err := c.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	c.Write([]byte(clientMsg))
	b := make([]byte, 256)
	c.Read(b)
	time.Sleep(50 * time.Millisecond)
	c.Close()
	wg.Wait()

	klMu.Lock()
	kl := append([]byte(nil), keylogBuf.Bytes()...)
	klMu.Unlock()
	return cliRec.bytes(), srvRec.bytes(), kl
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func clientRandomOf(hello []byte) []byte {
	// record(5) + hs header(4) + legacy_version(2) + random(32)
	if len(hello) < 11+32 {
		return nil
	}
	return hello[11 : 11+32]
}

func contains(chunks [][]byte, want string) bool {
	for _, c := range chunks {
		if bytes.Contains(c, []byte(want)) {
			return true
		}
	}
	return false
}

func TestRoundTripTLS13(t *testing.T) {
	cli, srv, kl := runExchange(t, tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256,
		"PING-secret-clientvalue", "PONG-secret-servervalue")

	clientRandom := clientRandomOf(cli)
	serverRandom := clientRandomOf(srv)
	keylog, err := ParseKeyLog(bytes.NewReader(kl))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := NewConn(keylog, clientRandom, serverRandom, TLS_AES_128_GCM_SHA256, VersionTLS13)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(conn.DecryptStream(false, IterRecords(srv)), "PONG-secret-servervalue") {
		t.Error("failed to decrypt server->client app data (TLS 1.3)")
	}
	if !contains(conn.DecryptStream(true, IterRecords(cli)), "PING-secret-clientvalue") {
		t.Error("failed to decrypt client->server app data (TLS 1.3)")
	}
}

func TestRoundTripTLS12(t *testing.T) {
	cli, srv, kl := runExchange(t, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		"PING-12-clientsecret", "PONG-12-serversecret")

	clientRandom := clientRandomOf(cli)
	serverRandom := clientRandomOf(srv)
	keylog, err := ParseKeyLog(bytes.NewReader(kl))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := NewConn(keylog, clientRandom, serverRandom, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, VersionTLS12)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(conn.DecryptStream(false, IterRecords(srv)), "PONG-12-serversecret") {
		t.Error("failed to decrypt server->client app data (TLS 1.2)")
	}
	if !contains(conn.DecryptStream(true, IterRecords(cli)), "PING-12-clientsecret") {
		t.Error("failed to decrypt client->server app data (TLS 1.2)")
	}
}

func TestParseKeyLog(t *testing.T) {
	kl, err := ParseKeyLog(bytes.NewReader([]byte(
		"# comment\nCLIENT_RANDOM aabbcc 001122\nSERVER_TRAFFIC_SECRET_0 aabbcc ddeeff\n")))
	if err != nil {
		t.Fatal(err)
	}
	if kl.Count() != 1 {
		t.Fatalf("expected 1 client-random, got %d", kl.Count())
	}
	if s, ok := kl.Secret([]byte{0xaa, 0xbb, 0xcc}, LabelMasterSecret); !ok || !bytes.Equal(s, []byte{0x00, 0x11, 0x22}) {
		t.Errorf("master secret lookup wrong: %x %v", s, ok)
	}
}
