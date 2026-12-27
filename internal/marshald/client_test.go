package marshald

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/loudmumble/mtls-core/certgen"
	"github.com/loudmumble/mtls-core/mtls"
)

func TestNewClientValidation(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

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
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")
	t.Setenv("LAMPREY_PUBLIC_URL", "")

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

	if endpoint != "http://localhost:8765" {
		t.Errorf("expected endpoint http://localhost:8765, got %q", endpoint)
	}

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
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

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

	// Negative: rogue CA server trusts the legitimate client CA pool (ca.Pool()),
	// so ONLY client-side server-cert verification can reject the rogue server.
	rogueCA, err := certgen.NewCA("rogue-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rCert, rKey, err := rogueCA.Issue("marshald", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rTLS, err := mtls.ServerConfig(rCert, rKey, ca.Pool())
	if err != nil {
		t.Fatal(err)
	}
	rln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var rogueHits int
	rSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		rogueHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = rSrv.Serve(tls.NewListener(rln, rTLS)) }()
	defer rSrv.Close()

	cRogue := NewClient("https://"+rln.Addr().String(), dir, ":8765")
	cRogue.agentID = "agent-lamprey-1"
	err = cRogue.Heartbeat(ctx)
	if err == nil {
		t.Fatal("expected rogue CA server to be rejected by mTLS client")
	}
	var unknownAuth x509.UnknownAuthorityError
	if !errors.As(err, &unknownAuth) {
		t.Fatalf("expected x509.UnknownAuthorityError from client server-cert verification, got: %v", err)
	}
	mu.Lock()
	gotRogueHits := rogueHits
	mu.Unlock()
	if gotRogueHits != 0 {
		t.Fatalf("rogue server received %d HTTP requests, want 0", gotRogueHits)
	}
}

func TestClientTLSFailsClosedOnInvalidOrPartialConfig(t *testing.T) {
	t.Setenv("MARSHALD_API_TOKEN", "")
	var hits int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Run("partial_env_vars", func(t *testing.T) {
		t.Setenv(tlsCertEnv, "/tmp/partial-cert.pem")
		t.Setenv(tlsKeyEnv, "")
		t.Setenv(tlsCAEnv, "")

		c := NewClient(srv.URL, t.TempDir(), ":8765")
		c.agentID = "agent-1"
		if err := c.Heartbeat(context.Background()); err == nil {
			t.Fatal("expected Heartbeat to fail closed on partial TLS env vars")
		}
		if err := c.ReloadCert(); err == nil {
			t.Fatal("expected ReloadCert to fail on partial TLS env vars")
		}
	})

	t.Run("unreadable_ca_file", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv(tlsCertEnv, filepath.Join(dir, "cert.pem"))
		t.Setenv(tlsKeyEnv, filepath.Join(dir, "key.pem"))
		t.Setenv(tlsCAEnv, filepath.Join(dir, "missing-ca.pem"))

		c := NewClient(srv.URL, t.TempDir(), ":8765")
		c.agentID = "agent-1"
		if err := c.Heartbeat(context.Background()); err == nil {
			t.Fatal("expected Heartbeat to fail closed on unreadable CA file")
		}
		if err := c.ReloadCert(); err == nil {
			t.Fatal("expected ReloadCert to fail on unreadable CA file")
		}
	})

	mu.Lock()
	gotHits := hits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("server received %d requests despite failed TLS config; want 0", gotHits)
	}
}

func TestClientRefusesBearerTokenOverCleartextHTTP(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "lamprey-secret-token")

	var httpHits int
	var mu sync.Mutex
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		httpHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	c := NewClient(httpSrv.URL, t.TempDir(), ":8765")
	c.agentID = "agent-1"
	if err := c.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected Heartbeat over cleartext HTTP with bearer token to fail")
	}

	mu.Lock()
	gotHits := httpHits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("cleartext HTTP server received %d requests; want 0", gotHits)
	}
}

func TestClientAutoHotReloadsRotatedCertificate(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	ca, err := certgen.NewCA("lamprey-rotate", 24*time.Hour)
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
	cliCert1, cliKey1, err := ca.IssueURI("lamprey", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, []*url.URL{spiffe}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cliCert2, cliKey2, err := ca.IssueURI("lamprey", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, []*url.URL{spiffe}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var serials []string
	srvTLS, err := mtls.ServerConfig(srvCertPEM, srvKeyPEM, ca.Pool())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			mu.Lock()
			serials = append(serials, r.TLS.PeerCertificates[0].SerialNumber.String())
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	svidDir := filepath.Join(dir, "svid")
	_ = os.MkdirAll(svidDir, 0o700)
	certPath := filepath.Join(svidDir, "cert.pem")
	keyPath := filepath.Join(svidDir, "key.pem")
	_ = os.WriteFile(certPath, cliCert1, 0o600)
	_ = os.WriteFile(keyPath, cliKey1, 0o600)
	_ = os.WriteFile(filepath.Join(svidDir, "ca.pem"), caPEM, 0o644)

	c := NewClient(srv.URL, dir, ":8765")
	c.agentID = "agent-rot"
	if err := c.Heartbeat(context.Background()); err != nil {
		t.Fatalf("initial Heartbeat: %v", err)
	}

	_ = os.WriteFile(certPath, cliCert2, 0o600)
	_ = os.WriteFile(keyPath, cliKey2, 0o600)
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	if err := c.Heartbeat(context.Background()); err != nil {
		t.Fatalf("post-rotation Heartbeat: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(serials) != 2 || serials[0] == serials[1] {
		t.Fatalf("expected 2 distinct client cert serials, got %v", serials)
	}
}

func TestClientRunWorkerRetriesFailedTerminalReports(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	var (
		mu              sync.Mutex
		completeTries   int
		failTries       int
		handlerRuns     = map[string]int{}
		taskStates      = map[string]string{"t-ok": "submitted", "t-err": "submitted"}
		completedOutput string
		failedOutput    string
		allDoneCh       = make(chan struct{})
		allDoneOnce     sync.Once
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/tasks":
			var out []Task
			for id, st := range taskStates {
				if st == "submitted" {
					out = append(out, Task{TaskID: id, Title: id, Status: st})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tasks": out})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/accept"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/accept")
			taskStates[id] = "working"
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete"):
			completeTries++
			if completeTries == 1 {
				http.Error(w, "transient unavailable", http.StatusServiceUnavailable)
				return
			}
			var body struct {
				OutputData string `json:"output_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/complete")
			taskStates[id] = "completed"
			completedOutput = body.OutputData
			w.WriteHeader(http.StatusOK)
			if taskStates["t-ok"] == "completed" && taskStates["t-err"] == "failed" {
				allDoneOnce.Do(func() { close(allDoneCh) })
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/fail"):
			failTries++
			if failTries == 1 {
				http.Error(w, "transient unavailable", http.StatusServiceUnavailable)
				return
			}
			var body struct {
				OutputData string `json:"output_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/fail")
			taskStates[id] = "failed"
			failedOutput = body.OutputData
			w.WriteHeader(http.StatusOK)
			if taskStates["t-ok"] == "completed" && taskStates["t-err"] == "failed" {
				allDoneOnce.Do(func() { close(allDoneCh) })
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, t.TempDir(), ":8765")
	c.agentID = "agent-retry"

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		c.RunWorker(ctx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			mu.Lock()
			handlerRuns[task.TaskID]++
			mu.Unlock()
			if task.TaskID == "t-err" {
				return "", errors.New("handler-failed")
			}
			return "preserved-output", nil
		})
	}()

	select {
	case <-allDoneCh:
		cancel()
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for retried terminal task reports")
	}
	<-doneCh

	mu.Lock()
	defer mu.Unlock()
	if handlerRuns["t-ok"] != 1 || handlerRuns["t-err"] != 1 {
		t.Fatalf("expected each handler to run once, got %v", handlerRuns)
	}
	if completeTries < 2 || failTries < 2 {
		t.Fatalf("expected retries on 503, got completeTries=%d failTries=%d", completeTries, failTries)
	}
	if completedOutput != "preserved-output" || failedOutput != "handler-failed" {
		t.Fatalf("unexpected outputs: completed=%q failed=%q", completedOutput, failedOutput)
	}
}

func TestClientMTLSRequiresHTTPSWithoutToken(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	ca, err := certgen.NewCA("lamprey-https-only", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	spiffe, _ := url.Parse("spiffe://fleet.local/agent/lamprey")
	cliCertPEM, cliKeyPEM, err := ca.IssueURI("lamprey", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, []*url.URL{spiffe}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	svidDir := filepath.Join(dir, "svid")
	_ = os.MkdirAll(svidDir, 0o700)
	_ = os.WriteFile(filepath.Join(svidDir, "cert.pem"), cliCertPEM, 0o600)
	_ = os.WriteFile(filepath.Join(svidDir, "key.pem"), cliKeyPEM, 0o600)
	_ = os.WriteFile(filepath.Join(svidDir, "ca.pem"), caPEM, 0o644)

	var httpHits int
	var mu sync.Mutex
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		httpHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	// Direct plain HTTP URL with mTLS credentials and no token must fail closed.
	cHTTP := NewClient(httpSrv.URL, dir, ":8765")
	cHTTP.agentID = "agent-mtls-http"
	if err := cHTTP.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected Heartbeat over cleartext HTTP with mTLS credentials to fail")
	}

	mu.Lock()
	gotHits := httpHits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("cleartext HTTP server received %d requests; want 0", gotHits)
	}
}

func TestClientRunWorkerDropsPermanent4xxTerminalReports(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	for _, code := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusConflict} {
		if !isPermanentReportError(&httpStatusError{statusCode: code, msg: "perm"}) {
			t.Fatalf("expected HTTP %d to be treated as permanent", code)
		}
	}
	for _, code := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		if isPermanentReportError(&httpStatusError{statusCode: code, msg: "retryable"}) {
			t.Fatalf("expected HTTP %d to be treated as retryable", code)
		}
	}

	var (
		mu         sync.Mutex
		taskStates = map[string]string{"t-perm": "submitted", "t-retry": "submitted"}
		permTries  int
		retryTries int
		doneCh     = make(chan struct{})
		doneOnce   sync.Once
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/tasks":
			var out []Task
			for id, st := range taskStates {
				if st == "submitted" {
					out = append(out, Task{TaskID: id, Title: id, Status: st})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tasks": out})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/accept"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/accept")
			taskStates[id] = "working"
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/complete")
			if id == "t-perm" {
				permTries++
				http.Error(w, "already terminal", http.StatusConflict)
				return
			}
			retryTries++
			if retryTries == 1 {
				http.Error(w, "rate limited", http.StatusTooManyRequests)
				return
			}
			taskStates[id] = "completed"
			w.WriteHeader(http.StatusOK)
			doneOnce.Do(func() { close(doneCh) })
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, t.TempDir(), ":8765")
	c.agentID = "agent-perm-drop"

	ctx, cancel := context.WithCancel(context.Background())
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		c.RunWorker(ctx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			return "ok:" + task.TaskID, nil
		})
	}()

	select {
	case <-doneCh:
		time.Sleep(60 * time.Millisecond)
		cancel()
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for retryable report delivery")
	}
	<-workerDone

	mu.Lock()
	defer mu.Unlock()
	if permTries != 1 {
		t.Fatalf("expected permanently rejected 409 report to be attempted once, got %d", permTries)
	}
	if retryTries < 2 {
		t.Fatalf("expected 429 report to be retried, got %d attempts", retryTries)
	}
}
