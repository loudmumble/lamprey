// Package tlsdecrypt decrypts TLS application data from captured records using
// secrets from an NSS key-log file (SSLKEYLOGFILE) — the standard, lawful way to
// inspect your own TLS traffic without a MITM. Pure Go: crypto/hkdf + crypto/aes
// + crypto/cipher. Supports TLS 1.3 and TLS 1.2 AEAD (AES-GCM) cipher suites.
package tlsdecrypt

import (
	"bufio"
	"encoding/hex"
	"io"
	"strings"
)

// KeyLog holds secrets indexed by client_random (hex), then by NSS label.
type KeyLog struct {
	// secrets[clientRandomHex][label] = secret bytes
	secrets map[string]map[string][]byte
}

// NSS key-log labels we use.
const (
	LabelMasterSecret    = "CLIENT_RANDOM"           // TLS 1.2 master secret
	LabelClientTraffic0  = "CLIENT_TRAFFIC_SECRET_0" // TLS 1.3 app data (client)
	LabelServerTraffic0  = "SERVER_TRAFFIC_SECRET_0" // TLS 1.3 app data (server)
	LabelClientHandshake = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
	LabelServerHandshake = "SERVER_HANDSHAKE_TRAFFIC_SECRET"
)

// ParseKeyLog reads an NSS key-log stream.
func ParseKeyLog(r io.Reader) (*KeyLog, error) {
	kl := &KeyLog{secrets: map[string]map[string][]byte{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		label, crHex, secretHex := fields[0], strings.ToLower(fields[1]), fields[2]
		secret, err := hex.DecodeString(secretHex)
		if err != nil {
			continue
		}
		if kl.secrets[crHex] == nil {
			kl.secrets[crHex] = map[string][]byte{}
		}
		kl.secrets[crHex][label] = secret
	}
	return kl, sc.Err()
}

// Count returns the number of distinct client-randoms with secrets.
func (kl *KeyLog) Count() int { return len(kl.secrets) }

// Secret returns the secret for a client_random (raw bytes) and label.
func (kl *KeyLog) Secret(clientRandom []byte, label string) ([]byte, bool) {
	m, ok := kl.secrets[hex.EncodeToString(clientRandom)]
	if !ok {
		return nil, false
	}
	s, ok := m[label]
	return s, ok
}
