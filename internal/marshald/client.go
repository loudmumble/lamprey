// Package marshald provides an mTLS-capable client and task worker for
// registering Lamprey with the Marshald agent registry and executing
// dispatched tasks.
package marshald

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/mtls-core/mtls"
)

const (
	tlsCertEnv = "LAMPREY_TLS_CERT"
	tlsKeyEnv  = "LAMPREY_TLS_KEY"
	tlsCAEnv   = "LAMPREY_TLS_CA"
)

type failClosedTransport struct {
	err error
}

func (t failClosedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, t.err
}

type httpStatusError struct {
	statusCode int
	msg        string
}

func (e *httpStatusError) Error() string {
	return e.msg
}

func isPermanentReportError(err error) bool {
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	return statusErr.statusCode >= 400 && statusErr.statusCode < 500 &&
		statusErr.statusCode != http.StatusRequestTimeout &&
		statusErr.statusCode != http.StatusTooManyRequests
}

// Task represents a task dispatched by Marshald to Lamprey.
type Task struct {
	TaskID      string `json:"task_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	InputData   string `json:"input_data"`
	Status      string `json:"status"`
}

// Client handles registration, heartbeats, and task polling with Marshald.
type Client struct {
	marshaldURL string
	dataDir     string
	listenAddr  string
	token       string
	httpClient  *http.Client
	transport   *http.Transport
	reloader    *mtls.CertReloader
	tlsCertPath string
	tlsKeyPath  string
	tlsErr      error

	certMu      sync.Mutex
	certModTime time.Time
	keyModTime  time.Time

	keyMu sync.Mutex

	mu      sync.RWMutex
	agentID string
}

func expandDir(dir string) string {
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(dir, "~"))
		}
	}
	return dir
}

func resolveTLSPaths(dataDir string) (certPath, keyPath, caPath string, configured bool, err error) {
	envCert := strings.TrimSpace(os.Getenv(tlsCertEnv))
	envKey := strings.TrimSpace(os.Getenv(tlsKeyEnv))
	envCA := strings.TrimSpace(os.Getenv(tlsCAEnv))
	if envCert != "" || envKey != "" || envCA != "" {
		if envCert == "" || envKey == "" || envCA == "" {
			return "", "", "", true, fmt.Errorf(
				"marshald: incomplete TLS configuration: %s, %s, and %s must all be set",
				tlsCertEnv, tlsKeyEnv, tlsCAEnv,
			)
		}
		return envCert, envKey, envCA, true, nil
	}
	if dataDir == "" {
		return "", "", "", false, nil
	}
	svidDir := filepath.Join(dataDir, "svid")
	c := filepath.Join(svidDir, "cert.pem")
	k := filepath.Join(svidDir, "key.pem")
	ca := filepath.Join(svidDir, "ca.pem")
	anyPresent := false
	for _, p := range []string{c, k, ca} {
		_, statErr := os.Stat(p)
		if statErr == nil {
			anyPresent = true
			break
		}
		if !os.IsNotExist(statErr) {
			return "", "", "", true, fmt.Errorf("marshald: stat SVID file %s: %w", p, statErr)
		}
	}
	if !anyPresent {
		return "", "", "", false, nil
	}
	return c, k, ca, true, nil
}

func buildMTLSConfig(dataDir string) (*tls.Config, *mtls.CertReloader, string, string, time.Time, time.Time, error) {
	certPath, keyPath, caPath, configured, err := resolveTLSPaths(dataDir)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, err
	}
	if !configured {
		return nil, nil, "", "", time.Time{}, time.Time{}, nil
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: read CA cert %s: %w", caPath, err)
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: invalid CA cert pool %s: %w", caPath, err)
	}
	var certMod, keyMod time.Time
	if ci, statErr := os.Stat(certPath); statErr == nil {
		certMod = ci.ModTime()
	}
	if ki, statErr := os.Stat(keyPath); statErr == nil {
		keyMod = ki.ModTime()
	}
	reloader, err := mtls.NewCertReloader(certPath, keyPath)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: load client cert/key (%s, %s): %w", certPath, keyPath, err)
	}
	cfg, err := mtls.DynamicClientConfig(reloader, pool, "")
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: build dynamic mTLS client config: %w", err)
	}
	return cfg, reloader, certPath, keyPath, certMod, keyMod, nil
}

// NewClient creates a new Marshald client. Returns nil if marshaldURL is empty
// or not a valid http/https URL.
func NewClient(marshaldURL, dataDir, listenAddr string) *Client {
	marshaldURL = strings.TrimRight(strings.TrimSpace(marshaldURL), "/")
	if marshaldURL == "" {
		return nil
	}
	u, err := url.Parse(marshaldURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		slog.Warn("marshald: invalid registry URL", "url", marshaldURL)
		return nil
	}
	resolvedDir := expandDir(dataDir)
	token := strings.TrimSpace(os.Getenv("MARSHALD_API_TOKEN"))

	var (
		rt        http.RoundTripper
		transport *http.Transport
	)
	tlsCfg, reloader, certPath, keyPath, certMod, keyMod, tlsErr := buildMTLSConfig(resolvedDir)
	if tlsErr == nil && tlsCfg != nil && !strings.EqualFold(u.Scheme, "https") {
		tlsErr = fmt.Errorf("marshald: refusing non-HTTPS scheme %q when mTLS credentials are configured", u.Scheme)
	}
	if tlsErr != nil {
		slog.Error("marshald: TLS configuration error; client will fail closed", "err", tlsErr)
		rt = failClosedTransport{err: tlsErr}
	} else {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			transport = dt.Clone()
		} else {
			transport = &http.Transport{}
		}
		if tlsCfg != nil {
			transport.TLSClientConfig = tlsCfg
		}
		rt = transport
	}

	c := &Client{
		marshaldURL: marshaldURL,
		dataDir:     resolvedDir,
		listenAddr:  listenAddr,
		token:       token,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: rt,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("marshald: redirects are disabled")
			},
		},
		transport:   transport,
		reloader:    reloader,
		tlsCertPath: certPath,
		tlsKeyPath:  keyPath,
		tlsErr:      tlsErr,
	}

	if tlsErr == nil && tlsCfg != nil && reloader != nil {
		c.certModTime = certMod
		c.keyModTime = keyMod
		origGetClientCert := tlsCfg.GetClientCertificate
		tlsCfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c.maybeReloadCert()
			return origGetClientCert(cri)
		}
	}
	return c
}

func (c *Client) maybeReloadCert() {
	if c == nil || c.reloader == nil || c.tlsCertPath == "" || c.tlsKeyPath == "" {
		return
	}
	c.certMu.Lock()
	defer c.certMu.Unlock()
	cInfo, cErr := os.Stat(c.tlsCertPath)
	kInfo, kErr := os.Stat(c.tlsKeyPath)
	if cErr != nil || kErr != nil {
		return
	}
	cMod := cInfo.ModTime()
	kMod := kInfo.ModTime()
	if cMod.Equal(c.certModTime) && kMod.Equal(c.keyModTime) {
		return
	}
	if err := c.reloader.Reload(); err != nil {
		slog.Warn("marshald: failed to hot-reload mTLS certificate; keeping active cert", "err", err)
		return
	}
	c.certModTime = cMod
	c.keyModTime = kMod
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	slog.Info("marshald: hot-reloaded rotated mTLS certificate")
}

// ReloadCert reloads the client's leaf SVID certificate and key from disk.
func (c *Client) ReloadCert() error {
	if c == nil {
		return nil
	}
	if c.tlsErr != nil {
		return c.tlsErr
	}
	if c.reloader == nil {
		return nil
	}
	c.certMu.Lock()
	defer c.certMu.Unlock()
	var cMod, kMod time.Time
	if ci, err := os.Stat(c.tlsCertPath); err == nil {
		cMod = ci.ModTime()
	}
	if ki, err := os.Stat(c.tlsKeyPath); err == nil {
		kMod = ki.ModTime()
	}
	if err := c.reloader.Reload(); err != nil {
		return err
	}
	c.certModTime = cMod
	c.keyModTime = kMod
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	if c == nil {
		return nil, fmt.Errorf("marshald: nil client")
	}
	if c.tlsErr != nil {
		return nil, c.tlsErr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c.maybeReloadCert()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.marshaldURL+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.reloader != nil && !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("marshald: refusing request over non-HTTPS scheme %q when mTLS is configured", req.URL.Scheme)
	}
	if c.token != "" {
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return nil, fmt.Errorf("marshald: refusing to send bearer token over non-HTTPS scheme %q", req.URL.Scheme)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return c.httpClient.Do(req)
}

// AgentID returns the registered Marshald agent ID, if known.
func (c *Client) AgentID() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentID
}

// Register checks if Lamprey is already registered in Marshald, and if not,
// registers it with a fresh Ed25519 keypair and records its agent ID.
// Fire-and-forget: errors are logged but never fatal.
func (c *Client) Register() {
	c.RegisterContext(context.Background())
}

// RegisterContext registers Lamprey with Marshald while respecting ctx cancellation.
func (c *Client) RegisterContext(ctx context.Context) {
	if c == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if c.tlsErr != nil {
		slog.Warn("marshald registration: aborted due to TLS config error", "err", c.tlsErr)
		return
	}

	if id, ok := c.lookupAgentID(ctx); ok {
		c.mu.Lock()
		c.agentID = id
		c.mu.Unlock()
		slog.Info("lamprey already registered in marshald", "agent_id", id)
		return
	}
	if ctx.Err() != nil {
		return
	}

	pubHex, privHex, err := c.loadOrCreateKeyPair()
	if err != nil {
		slog.Warn("marshald registration: keypair error", "err", err)
		return
	}

	endpoint := strings.TrimSpace(os.Getenv("LAMPREY_PUBLIC_URL"))
	if endpoint == "" {
		endpoint = fmt.Sprintf("http://localhost%s", c.listenAddr)
	}
	owner := "system"
	name := "lamprey"
	msg := fmt.Sprintf("%s|%s|%s", name, endpoint, owner)

	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		slog.Warn("marshald registration: bad private key", "err", err)
		return
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), []byte(msg))
	sigHex := hex.EncodeToString(sig)

	body := map[string]interface{}{
		"name":        name,
		"description": "Real-time network traffic analysis and Intrusion Detection System (IDS)",
		"capabilities": []map[string]string{
			{"name": "traffic-analysis", "description": "Dissect PCAP/PCAPNG and live network traffic"},
			{"name": "ids-scanning", "description": "Detect threats with Aho-Corasick and Suricata-subset IDS rules"},
			{"name": "credential-leak-detection", "description": "Detect cleartext credential leaks in network payloads"},
		},
		"skills":       []string{"pcap-analysis", "ids", "dns-tls-inspection", "anomaly-detection"},
		"endpoint":     endpoint,
		"protocols":    []string{"mcp", "websocket"},
		"owner":        owner,
		"input_modes":  []string{"application/json", "text/plain"},
		"output_modes": []string{"application/json"},
		"public_key":   pubHex,
		"signature":    sigHex,
	}

	jsonBody, err := json.Marshal(body)
	if err != nil {
		slog.Warn("marshald registration: marshal error", "err", err)
		return
	}

	resp, err := c.do(ctx, http.MethodPost, "/agents", jsonBody)
	if err != nil {
		slog.Warn("marshald registration: request failed", "err", err)
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		var out struct {
			AgentID string `json:"agent_id"`
			Agent   struct {
				AgentID string `json:"agent_id"`
			} `json:"agent"`
		}
		if json.Unmarshal(data, &out) == nil {
			id := out.Agent.AgentID
			if id == "" {
				id = out.AgentID
			}
			if id != "" {
				c.mu.Lock()
				c.agentID = id
				c.mu.Unlock()
			}
		}
		slog.Info("lamprey registered in marshald", "agent_id", c.AgentID())
	} else {
		slog.Warn("marshald registration: unexpected status", "status", resp.StatusCode)
	}
}

// isRegistered checks if an agent named "lamprey" already exists in Marshald.
func (c *Client) isRegistered() bool {
	_, ok := c.lookupAgentID(context.Background())
	return ok
}

func (c *Client) lookupAgentID(ctx context.Context) (string, bool) {
	resp, err := c.do(ctx, http.MethodGet, "/agents", nil)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	// Read at most 1MB to avoid unbounded memory
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", false
	}

	var agentList struct {
		Agents []struct {
			AgentID string `json:"agent_id"`
			Name    string `json:"name"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(data, &agentList); err != nil {
		return "", false
	}
	for _, a := range agentList.Agents {
		if a.Name == "lamprey" {
			return a.AgentID, true
		}
	}
	return "", false
}

// Heartbeat reports liveness to Marshald for the registered agent.
func (c *Client) Heartbeat(ctx context.Context) error {
	if c == nil {
		return fmt.Errorf("marshald: nil client")
	}
	id := c.AgentID()
	if id == "" {
		return fmt.Errorf("marshald: agent not registered")
	}
	resp, err := c.do(ctx, http.MethodPost, "/agents/"+url.PathEscape(id)+"/heartbeat", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("marshald heartbeat: status %d", resp.StatusCode)
	}
	return nil
}

// PollPendingTasks fetches tasks currently submitted to Lamprey.
func (c *Client) PollPendingTasks(ctx context.Context) ([]Task, error) {
	if c == nil {
		return nil, fmt.Errorf("marshald: nil client")
	}
	id := c.AgentID()
	if id == "" {
		return nil, fmt.Errorf("marshald: agent not registered")
	}
	resp, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/tasks?agent_id=%s&status=submitted", url.QueryEscape(id)), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("marshald poll tasks: status %d", resp.StatusCode)
	}
	var out struct {
		Tasks []Task `json:"tasks"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Tasks, nil
}

// AcceptTask transitions a submitted task to working.
func (c *Client) AcceptTask(ctx context.Context, taskID string) error {
	if c == nil {
		return fmt.Errorf("marshald: nil client")
	}
	if taskID == "" {
		return fmt.Errorf("marshald: taskID is required")
	}
	resp, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/tasks/%s/accept", url.PathEscape(taskID)), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("marshald accept %s: status %d", taskID, resp.StatusCode)
	}
	return nil
}

// CompleteTask marks a task completed with output_data.
func (c *Client) CompleteTask(ctx context.Context, taskID, output string) error {
	if c == nil {
		return fmt.Errorf("marshald: nil client")
	}
	if taskID == "" {
		return fmt.Errorf("marshald: taskID is required")
	}
	payload, err := json.Marshal(map[string]string{"output_data": output})
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/tasks/%s/complete", url.PathEscape(taskID)), payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return &httpStatusError{
			statusCode: resp.StatusCode,
			msg:        fmt.Sprintf("marshald complete %s: status %d", taskID, resp.StatusCode),
		}
	}
	return nil
}

// FailTask marks a task failed with reason as output_data.
func (c *Client) FailTask(ctx context.Context, taskID, reason string) error {
	if c == nil {
		return fmt.Errorf("marshald: nil client")
	}
	if taskID == "" {
		return fmt.Errorf("marshald: taskID is required")
	}
	payload, err := json.Marshal(map[string]string{"output_data": reason})
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/tasks/%s/fail", url.PathEscape(taskID)), payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return &httpStatusError{
			statusCode: resp.StatusCode,
			msg:        fmt.Sprintf("marshald fail %s: status %d", taskID, resp.StatusCode),
		}
	}
	return nil
}

const maxPendingReports = 64

type pendingReport struct {
	taskID    string
	completed bool
	payload   string
	attempts  int
	nextRetry time.Time
}

func reportBackoff(interval time.Duration, attempts int) time.Duration {
	base := interval
	if base <= 0 {
		base = 500 * time.Millisecond
	}
	if base > 2*time.Second {
		base = 2 * time.Second
	}
	d := base
	for i := 1; i < attempts && d < 30*time.Second; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

func hasPendingReport(pending []pendingReport, taskID string) bool {
	for _, p := range pending {
		if p.taskID == taskID {
			return true
		}
	}
	return false
}

// RunWorker polls Marshald on interval, executing handler for each submitted task.
// Failed terminal reports (CompleteTask / FailTask) are retained and retried
// with bounded backoff without re-running handler.
func (c *Client) RunWorker(ctx context.Context, interval time.Duration, handler func(context.Context, Task) (string, error)) {
	if c == nil || handler == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if ctx.Err() != nil {
		return
	}

	flushTimeout := interval / 2
	if flushTimeout < 2*time.Second {
		flushTimeout = 2 * time.Second
	}
	if flushTimeout > 5*time.Second {
		flushTimeout = 5 * time.Second
	}

	var pending []pendingReport

	sendReport := func(repCtx context.Context, taskID string, completed bool, payload string) error {
		if completed {
			return c.CompleteTask(repCtx, taskID, payload)
		}
		return c.FailTask(repCtx, taskID, payload)
	}

	flushPending := func() {
		if len(pending) == 0 || ctx.Err() != nil {
			return
		}
		flushCtx, cancel := context.WithTimeout(ctx, flushTimeout)
		defer cancel()

		now := time.Now()
		var unattempted []pendingReport
		var deferred []pendingReport
		for i, p := range pending {
			if ctx.Err() != nil || flushCtx.Err() != nil {
				unattempted = append(unattempted, pending[i:]...)
				break
			}
			if now.Before(p.nextRetry) {
				deferred = append(deferred, p)
				continue
			}
			if err := sendReport(flushCtx, p.taskID, p.completed, p.payload); err != nil {
				if ctx.Err() != nil {
					unattempted = append(unattempted, pending[i:]...)
					break
				}
				if isPermanentReportError(err) {
					slog.Warn("marshald worker: terminal report permanently rejected; dropping",
						"task_id", p.taskID, "completed", p.completed, "attempts", p.attempts+1, "err", err)
					continue
				}
				p.attempts++
				p.nextRetry = time.Now().Add(reportBackoff(interval, p.attempts))
				slog.Warn("marshald worker: terminal report retry failed",
					"task_id", p.taskID, "completed", p.completed, "attempts", p.attempts, "err", err)
				deferred = append(deferred, p)
				continue
			}
		}
		remaining := pending[:0]
		remaining = append(remaining, unattempted...)
		remaining = append(remaining, deferred...)
		clear(pending[len(remaining):])
		pending = remaining
	}

	recordTerminal := func(taskID string, completed bool, payload string) {
		repCtx, cancel := context.WithTimeout(ctx, flushTimeout)
		err := sendReport(repCtx, taskID, completed, payload)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if isPermanentReportError(err) {
				slog.Warn("marshald worker: terminal report permanently rejected; dropping",
					"task_id", taskID, "completed", completed, "err", err)
				return
			}
			slog.Warn("marshald worker: terminal report failed; queued for retry",
				"task_id", taskID, "completed", completed, "err", err)
			pending = append(pending, pendingReport{
				taskID:    taskID,
				completed: completed,
				payload:   payload,
				attempts:  1,
				nextRetry: time.Now().Add(reportBackoff(interval, 1)),
			})
		}
	}

	runOnce := func() {
		if ctx.Err() != nil {
			return
		}
		if c.AgentID() == "" {
			c.RegisterContext(ctx)
			if c.AgentID() == "" {
				return
			}
		}
		if err := c.Heartbeat(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("marshald worker: heartbeat failed", "err", err)
		}
		flushPending()
		if ctx.Err() != nil {
			return
		}
		if len(pending) >= maxPendingReports {
			slog.Warn("marshald worker: pending report backlog full; pausing task polling",
				"pending", len(pending), "limit", maxPendingReports)
			return
		}
		tasks, err := c.PollPendingTasks(ctx)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("marshald worker: poll failed", "err", err)
			}
			return
		}
		for _, t := range tasks {
			if ctx.Err() != nil {
				return
			}
			if len(pending) >= maxPendingReports {
				slog.Warn("marshald worker: pending report backlog full; pausing task acceptance",
					"pending", len(pending), "limit", maxPendingReports)
				break
			}
			if hasPendingReport(pending, t.TaskID) {
				continue
			}
			if err := c.AcceptTask(ctx, t.TaskID); err != nil {
				slog.Warn("marshald worker: accept failed", "task_id", t.TaskID, "err", err)
				continue
			}
			out, err := handler(ctx, t)
			if err != nil {
				recordTerminal(t.TaskID, false, err.Error())
			} else {
				recordTerminal(t.TaskID, true, out)
			}
		}
	}

	runOnce()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".marshald-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// loadOrCreateKeyPair loads an Ed25519 keypair from the data directory,
// or generates a new one if none exists. The keypair is stored as hex in
// a JSON file at {dataDir}/marshald_key.json.
func (c *Client) loadOrCreateKeyPair() (pubHex, privHex string, err error) {
	c.keyMu.Lock()
	defer c.keyMu.Unlock()

	keyFile := filepath.Join(c.dataDir, "marshald_key.json")

	data, err := os.ReadFile(keyFile)
	if err == nil {
		var kp struct {
			PublicKey  string `json:"public_key"`
			PrivateKey string `json:"private_key"`
		}
		if json.Unmarshal(data, &kp) == nil && kp.PublicKey != "" && kp.PrivateKey != "" {
			return kp.PublicKey, kp.PrivateKey, nil
		}
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", fmt.Errorf("generate keypair: %w", err)
	}
	pubHex = hex.EncodeToString(pub)
	privHex = hex.EncodeToString(priv)

	if c.dataDir != "" {
		kpJSON, _ := json.Marshal(map[string]string{
			"public_key":  pubHex,
			"private_key": privHex,
		})
		if writeErr := atomicWriteFile(keyFile, kpJSON, 0o600); writeErr != nil {
			slog.Warn("marshald: could not persist keypair", "err", writeErr)
		}
	}

	return pubHex, privHex, nil
}
