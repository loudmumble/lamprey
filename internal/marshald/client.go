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
	mu          sync.RWMutex
	agentID     string
	httpClient  *http.Client
}

func expandDir(dir string) string {
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(dir, "~"))
		}
	}
	return dir
}

func buildMTLSConfig(dataDir string) *tls.Config {
	certPath := os.Getenv("LAMPREY_TLS_CERT")
	keyPath := os.Getenv("LAMPREY_TLS_KEY")
	caPath := os.Getenv("LAMPREY_TLS_CA")
	if certPath == "" && dataDir != "" {
		svidDir := filepath.Join(dataDir, "svid")
		c, k, ca := filepath.Join(svidDir, "cert.pem"), filepath.Join(svidDir, "key.pem"), filepath.Join(svidDir, "ca.pem")
		if _, err := os.Stat(c); err == nil {
			certPath, keyPath, caPath = c, k, ca
		}
	}
	if certPath == "" || keyPath == "" || caPath == "" {
		return nil
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		slog.Warn("marshald: failed to read CA cert", "path", caPath, "err", err)
		return nil
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		slog.Warn("marshald: invalid CA cert pool", "err", err)
		return nil
	}
	reloader, err := mtls.NewCertReloader(certPath, keyPath)
	if err != nil {
		slog.Warn("marshald: failed to load client cert reloader", "err", err)
		return nil
	}
	cfg, err := mtls.DynamicClientConfig(reloader, pool, "")
	if err != nil {
		slog.Warn("marshald: failed to build dynamic mTLS client config", "err", err)
		return nil
	}
	return cfg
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
	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	if tlsCfg := buildMTLSConfig(resolvedDir); tlsCfg != nil {
		transport.TLSClientConfig = tlsCfg
	}
	return &Client{
		marshaldURL: marshaldURL,
		dataDir:     resolvedDir,
		listenAddr:  listenAddr,
		token:       os.Getenv("MARSHALD_API_TOKEN"),
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("marshald: redirects are disabled")
			},
		},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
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
	if c.token != "" {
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
	if c == nil {
		return
	}

	if id, ok := c.lookupAgentID(context.Background()); ok {
		c.mu.Lock()
		c.agentID = id
		c.mu.Unlock()
		slog.Info("lamprey already registered in marshald", "agent_id", id)
		return
	}

	pubHex, privHex, err := c.loadOrCreateKeyPair()
	if err != nil {
		slog.Warn("marshald registration: keypair error", "err", err)
		return
	}

	endpoint := os.Getenv("LAMPREY_PUBLIC_URL")
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://localhost%s", c.listenAddr)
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

	resp, err := c.do(context.Background(), http.MethodPost, "/agents", jsonBody)
	if err != nil {
		slog.Warn("marshald registration: request failed", "err", err)
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode == http.StatusCreated {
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
		return fmt.Errorf("marshald complete %s: status %d", taskID, resp.StatusCode)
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
		return fmt.Errorf("marshald fail %s: status %d", taskID, resp.StatusCode)
	}
	return nil
}

// RunWorker polls Marshald on interval, executing handler for each submitted task.
func (c *Client) RunWorker(ctx context.Context, interval time.Duration, handler func(context.Context, Task) (string, error)) {
	if c == nil || handler == nil {
		return
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.Heartbeat(ctx)
			tasks, err := c.PollPendingTasks(ctx)
			if err != nil {
				continue
			}
			for _, t := range tasks {
				if err := c.AcceptTask(ctx, t.TaskID); err != nil {
					continue
				}
				out, err := handler(ctx, t)
				if err != nil {
					_ = c.FailTask(ctx, t.TaskID, err.Error())
				} else {
					_ = c.CompleteTask(ctx, t.TaskID, out)
				}
			}
		}
	}
}

// loadOrCreateKeyPair loads an Ed25519 keypair from the data directory,
// or generates a new one if none exists. The keypair is stored as hex in
// a JSON file at {dataDir}/marshald_key.json.
func (c *Client) loadOrCreateKeyPair() (pubHex, privHex string, err error) {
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

	kpJSON, _ := json.Marshal(map[string]string{
		"public_key":  pubHex,
		"private_key": privHex,
	})
	if err := os.MkdirAll(c.dataDir, 0o700); err != nil {
		slog.Warn("marshald: could not create data directory", "err", err)
	}
	if writeErr := os.WriteFile(keyFile, kpJSON, 0o600); writeErr != nil {
		slog.Warn("marshald: could not persist keypair", "err", writeErr)
	}

	return pubHex, privHex, nil
}
