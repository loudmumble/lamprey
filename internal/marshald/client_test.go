package marshald

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/loudmumble/mtls-core/certgen"
	"github.com/loudmumble/mtls-core/mtls"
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

func TestClientMTLSRegisterTaskRoundTripAndRogueCARejection(t *testing.T) {
	t.Setenv("LAMPREY_TLS_CERT", "")
	t.Setenv("LAMPREY_TLS_KEY", "")
	t.Setenv("LAMPREY_TLS_CA", "")
	t.Setenv("MARSHALD_API_TOKEN", "lamprey-test-token")

	dir := t.TempDir()
	svidDir := filepath.Join(dir, "svid")
	if err := os.MkdirAll(svidDir, 0o700); err != nil {
		t.Fatal(err)
	}

	ca, err := certgen.NewCA("lamprey-test-fleet", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM, srvKeyPEM, err := ca.Issue("marshald", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	spiffe, _ := url.Parse("spiffe://fleet.local/agent/lamprey")
	cliCertPEM, cliKeyPEM, err := ca.IssueURI("lamprey", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, []*url.URL{spiffe}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svidDir, "cert.pem"), cliCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svidDir, "key.pem"), cliKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svidDir, "ca.pem"), caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	registered := false
	accepted, completed, heartbeated := false, false, false
	var completedOutput string

	mux := http.NewServeMux()
	mux.HandleFunc("GET /agents", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		isReg := registered
		mu.Unlock()
		if isReg {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents": []map[string]string{{"agent_id": "agent-lamprey-1", "name": "lamprey"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"agents": []any{}})
	})
	mux.HandleFunc("POST /agents", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "expected TLS 1.3", http.StatusForbidden)
			return
		}
		if r.Header.Get("Authorization") != "Bearer lamprey-test-token" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		id, err := mtls.PeerIdentity(r.TLS)
		if err != nil || id.Name != "lamprey" {
			http.Error(w, "bad peer", http.StatusForbidden)
			return
		}
		mu.Lock()
		registered = true
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"agent": map[string]string{"agent_id": "agent-lamprey-1"}})
	})
	mux.HandleFunc("POST /agents/{id}/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer lamprey-test-token" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		heartbeated = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("agent_id") != "agent-lamprey-1" || r.URL.Query().Get("status") != "submitted" {
			http.Error(w, "unexpected query", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tasks": []Task{{TaskID: "t-lamprey-1", Title: "pcap-scan", InputData: `{"pcap":"capture.pcap"}`, Status: "submitted"}},
		})
	})
	mux.HandleFunc("POST /tasks/{id}/accept", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		accepted = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /tasks/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			OutputData string `json:"output_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		completed = true
		completedOutput = req.OutputData
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	srvTLS, err := mtls.ServerConfig(srvCertPEM, srvKeyPEM, ca.Pool())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(tls.NewListener(ln, srvTLS)) }()
	defer httpSrv.Close()

	c := NewClient("https://"+ln.Addr().String(), dir, ":8765")
	c.Register()
	if c.AgentID() != "agent-lamprey-1" {
		t.Fatalf("expected agent-lamprey-1, got %q", c.AgentID())
	}

	// Second client instance should recover agent_id from GET /agents without re-registering.
	c2 := NewClient("https://"+ln.Addr().String(), dir, ":8765")
	c2.Register()
	if c2.AgentID() != "agent-lamprey-1" {
		t.Fatalf("expected recovered agent-lamprey-1, got %q", c2.AgentID())
	}

	ctx := context.Background()
	if err := c.Heartbeat(ctx); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	tasks, err := c.PollPendingTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].TaskID != "t-lamprey-1" {
		t.Fatalf("poll tasks: err=%v tasks=%+v", err, tasks)
	}
	if err := c.AcceptTask(ctx, "t-lamprey-1"); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := c.CompleteTask(ctx, "t-lamprey-1", "done"); err != nil {
		t.Fatalf("complete: %v", err)
	}
	mu.Lock()
	ok := accepted && completed && heartbeated && completedOutput == "done"
	mu.Unlock()
	if !ok {
		t.Fatalf("expected heartbeat/accept/complete all true: hb=%v accept=%v complete=%v out=%q", heartbeated, accepted, completed, completedOutput)
	}

	// Negative: rogue CA server must be rejected by client TLS verification.
	rogueCA, err := certgen.NewCA("rogue-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rCert, rKey, err := rogueCA.Issue("marshald", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rTLS, err := mtls.ServerConfig(rCert, rKey, rogueCA.Pool())
	if err != nil {
		t.Fatal(err)
	}
	rln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rSrv := &http.Server{Handler: mux}
	go func() { _ = rSrv.Serve(tls.NewListener(rln, rTLS)) }()
	defer rSrv.Close()

	cRogue := NewClient("https://"+rln.Addr().String(), dir, ":8765")
	cRogue.agentID = "agent-lamprey-1"
	if err := cRogue.Heartbeat(ctx); err == nil {
		t.Fatal("expected rogue CA server to be rejected by mTLS client")
	}
}
