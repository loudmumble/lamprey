package stream

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func generateSelfSignedCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestStreamAuthTokenAndTLS(t *testing.T) {
	certFile, keyFile := generateSelfSignedCert(t)
	srv := NewStreamServer("127.0.0.1", 18779)
	srv.AuthToken = "super-secret-stream-token"
	srv.TLSCertFile = certFile
	srv.TLSKeyFile = keyFile

	info := srv.Start()
	if errStr, ok := info["error"]; ok {
		t.Fatalf("failed to start TLS stream server: %v", errStr)
	}
	defer srv.Stop()

	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	wssURL := fmt.Sprintf("wss://127.0.0.1:%d/ws", srv.Port)

	// Missing token -> 401
	if conn, resp, err := dialer.Dial(wssURL, nil); err == nil {
		conn.Close()
		t.Fatal("expected 401 without bearer token")
	} else if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 status, got resp=%v err=%v", resp, err)
	}

	// Wrong token -> 401
	badHdr := http.Header{"Authorization": []string{"Bearer wrong-token"}}
	if conn, resp, err := dialer.Dial(wssURL, badHdr); err == nil {
		conn.Close()
		t.Fatal("expected 401 with wrong bearer token")
	} else if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 status, got resp=%v err=%v", resp, err)
	}

	// Valid bearer token over wss:// -> succeeds and receives broadcast
	goodHdr := http.Header{"Authorization": []string{"Bearer super-secret-stream-token"}}
	conn, _, err := dialer.Dial(wssURL, goodHdr)
	if err != nil {
		t.Fatalf("expected wss:// dial with valid token to succeed: %v", err)
	}
	defer conn.Close()

	// The client's handshake completes before the server registers the
	// connection; wait for registration so the broadcast is not raced.
	waitForConnectedClients(t, srv, 1)
	srv.Broadcast(&WSMessage{Event: "alert", Data: map[string]interface{}{"ok": true}})
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if m, err := WSMessageFromJSON(string(msg)); err != nil || m.Event != "alert" {
		t.Errorf("unexpected wss message: %s (err=%v)", string(msg), err)
	}
}

// waitForConnectedClients blocks until the server has registered n WebSocket
// connections (or fails the test after 2s).
func waitForConnectedClients(t *testing.T, srv *StreamServer, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, _ := srv.Status()["connected_clients"].(int); c >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d connected client(s)", n)
}
