// Package marshald provides a client for registering Lamprey with the Marshald agent registry.
package marshald

import (
	"bytes"
	"crypto/ed25519"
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
	"time"
)

// Client handles registration with the Marshald agent marketplace.
type Client struct {
	marshaldURL string
	dataDir     string
	listenAddr  string
	httpClient  *http.Client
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
	return &Client{
		marshaldURL: marshaldURL,
		dataDir:     dataDir,
		listenAddr:  listenAddr,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("marshald: redirects are disabled")
			},
		},
	}
}

// Register checks if Lamprey is already registered in Marshald, and if not,
// registers it with a fresh Ed25519 keypair. Fire-and-forget: errors are
// logged but never fatal.
func (c *Client) Register() {
	if c == nil {
		return
	}

	if c.isRegistered() {
		slog.Info("lamprey already registered in marshald")
		return
	}

	pubHex, privHex, err := c.loadOrCreateKeyPair()
	if err != nil {
		slog.Warn("marshald registration: keypair error", "err", err)
		return
	}

	endpoint := os.Getenv("LAMPREY_PUBLIC_URL")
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

	resp, err := c.httpClient.Post(c.marshaldURL+"/agents", "application/json", bytes.NewReader(jsonBody))
	if err != nil {
		slog.Warn("marshald registration: request failed", "err", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

	if resp.StatusCode == http.StatusCreated {
		slog.Info("lamprey registered in marshald")
	} else {
		slog.Warn("marshald registration: unexpected status", "status", resp.StatusCode)
	}
}

// isRegistered checks if an agent named "lamprey" already exists in Marshald.
func (c *Client) isRegistered() bool {
	resp, err := c.httpClient.Get(c.marshaldURL + "/agents")
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	// Read at most 1MB to avoid unbounded memory
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return false
	}

	var agentList struct {
		Agents []struct {
			Name string `json:"name"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(data, &agentList); err != nil {
		return false
	}
	for _, a := range agentList.Agents {
		if a.Name == "lamprey" {
			return true
		}
	}
	return false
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
