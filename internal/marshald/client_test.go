package marshald

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestNewClientValidation(t *testing.T) {
	if c := NewClient("", t.TempDir(), ":8765"); c != nil {
		t.Error("expected nil client for empty URL")
	}
	if c := NewClient("ftp://example.com", t.TempDir(), ":8765"); c != nil {
		t.Error("expected nil client for non-http/https scheme")
	}
	c := NewClient("http://127.0.0.1:9000/", t.TempDir(), ":8765")
	if c == nil || c.marshaldURL != "http://127.0.0.1:9000" {
		t.Fatalf("expected trailing slash trimmed, got %+v", c)
	}
}

func TestRegisterEd25519AndIdempotency(t *testing.T) {
	var mu sync.Mutex
	registered := false
	postCount := 0
	var gotBody map[string]interface{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/agents":
			if registered {
				_, _ = w.Write([]byte(`{"agents":[{"name":"lamprey"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"agents":[]}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/agents":
			postCount++
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			registered = true
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := NewClient(srv.URL+"/", dir, ":8765")
	c.Register()

	mu.Lock()
	if postCount != 1 {
		t.Fatalf("expected 1 POST /agents, got %d", postCount)
	}
	if gotBody["name"] != "lamprey" {
		t.Errorf("expected agent name=lamprey, got %v", gotBody["name"])
	}
	pubHex, _ := gotBody["public_key"].(string)
	sigHex, _ := gotBody["signature"].(string)
	endpoint, _ := gotBody["endpoint"].(string)
	owner, _ := gotBody["owner"].(string)
	mu.Unlock()

	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("invalid public key: %q err=%v", pubHex, err)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		t.Fatalf("invalid signature hex: %v", err)
	}
	msg := fmt.Sprintf("lamprey|%s|%s", endpoint, owner)
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig) {
		t.Error("Ed25519 registration signature failed verification")
	}

	// Verify keypair persisted with 0600 perms and reused on subsequent calls.
	keyPath := filepath.Join(dir, "marshald_key.json")
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("key file not persisted: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("expected 0600 key perms, got %o", fi.Mode().Perm())
	}
	pub2, _, err := c.loadOrCreateKeyPair()
	if err != nil || pub2 != pubHex {
		t.Errorf("keypair not reused across calls: got %q want %q err=%v", pub2, pubHex, err)
	}

	// Second Register() must see isRegistered()==true and NOT POST again.
	c.Register()
	mu.Lock()
	defer mu.Unlock()
	if postCount != 1 {
		t.Errorf("expected idempotent Register() (postCount=1), got %d", postCount)
	}
}

func TestIsRegisteredRejectsNon200AndRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agents" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"agents":[{"name":"lamprey"}]}`))
			return
		}
		http.Redirect(w, r, "http://example.com", http.StatusFound)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, t.TempDir(), ":8765")
	if c.isRegistered() {
		t.Error("expected isRegistered() to return false on HTTP 500")
	}

	// Redirect server must also return false (not follow redirect)
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	c2 := NewClient(redirSrv.URL, t.TempDir(), ":8765")
	if c2.isRegistered() {
		t.Error("expected isRegistered() to reject redirects")
	}
}
