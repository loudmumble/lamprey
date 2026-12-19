// Package detector scans packet payloads for leaked credentials, API keys,
// tokens, and other sensitive data patterns commonly found in cleartext protocols.
package detector

import (
	"encoding/base64"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/loudmumble/lamprey/pkg/capture"
)

// CredentialType represents types of detected credentials.
type CredentialType string

const (
	TypePassword      CredentialType = "password"
	TypeAPIKey        CredentialType = "api_key"
	TypeBearerToken   CredentialType = "bearer_token"
	TypeBasicAuth     CredentialType = "basic_auth"
	TypeCookieSession CredentialType = "cookie_session"
	TypeAWSKey        CredentialType = "aws_key"
	TypePrivateKey    CredentialType = "private_key"
	TypeDatabaseURI   CredentialType = "database_uri"
	TypeGenericSecret CredentialType = "generic_secret"
	TypeJWT           CredentialType = "jwt"
	TypeNTLM          CredentialType = "ntlm"
	TypeGitHubToken   CredentialType = "github_token"
	TypeSlackToken    CredentialType = "slack_token"
	TypeGoogleAPIKey  CredentialType = "google_api_key"
	TypeStripeKey     CredentialType = "stripe_key"
	TypeSlackWebhook  CredentialType = "slack_webhook"
)

// Severity represents the severity level of a credential finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// SeverityMap maps credential types to their severity levels.
var SeverityMap = map[CredentialType]Severity{
	TypePassword:      SeverityCritical,
	TypeAPIKey:        SeverityHigh,
	TypeBearerToken:   SeverityHigh,
	TypeBasicAuth:     SeverityCritical,
	TypeCookieSession: SeverityMedium,
	TypeAWSKey:        SeverityCritical,
	TypePrivateKey:    SeverityCritical,
	TypeDatabaseURI:   SeverityCritical,
	TypeGenericSecret: SeverityMedium,
	TypeJWT:           SeverityHigh,
	TypeNTLM:          SeverityHigh,
	TypeGitHubToken:   SeverityCritical,
	TypeSlackToken:    SeverityCritical,
	TypeGoogleAPIKey:  SeverityHigh,
	TypeStripeKey:     SeverityCritical,
	TypeSlackWebhook:  SeverityHigh,
}

// CredentialFinding represents a detected credential or sensitive data leak.
type CredentialFinding struct {
	CredentialType CredentialType `json:"type"`
	Severity       Severity       `json:"severity"`
	MatchedValue   string         `json:"matched_value"`
	Context        string         `json:"context"`
	SrcIP          string         `json:"src_ip,omitempty"`
	DstIP          string         `json:"dst_ip,omitempty"`
	SrcPort        int            `json:"src_port,omitempty"`
	DstPort        int            `json:"dst_port,omitempty"`
	Timestamp      float64        `json:"timestamp,omitempty"`
}

// Summary returns a structured summary of the finding.
func (f *CredentialFinding) Summary() map[string]interface{} {
	valueHint := f.MatchedValue
	if len(valueHint) > 8 {
		valueHint = valueHint[:8] + "..."
	}
	var src, dst interface{}
	if f.SrcIP != "" {
		src = net.JoinHostPort(f.SrcIP, strconv.Itoa(f.SrcPort))
	}
	if f.DstIP != "" {
		dst = net.JoinHostPort(f.DstIP, strconv.Itoa(f.DstPort))
	}
	return map[string]interface{}{
		"type":       string(f.CredentialType),
		"severity":   string(f.Severity),
		"value_hint": valueHint,
		"src":        src,
		"dst":        dst,
	}
}

type patternDef struct {
	re       *regexp.Regexp
	credType CredentialType
	// validate, when non-nil, must return true for the captured value to be
	// reported. Used to suppress false positives on structured tokens.
	validate func(string) bool
}

var patterns = []patternDef{
	{re: regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[=:]\s*([^\s&;"']{3,})`), credType: TypePassword},
	// Cleartext protocol logins: FTP/POP3 PASS, IMAP LOGIN, SMTP/IMAP AUTH PLAIN.
	{re: regexp.MustCompile(`(?im)^PASS +([^\r\n]{1,128})`), credType: TypePassword},
	{re: regexp.MustCompile(`(?m)^[A-Za-z]{0,8}[0-9][A-Za-z0-9.]{0,8} +(?i:LOGIN) +[^\s]+ +([^\r\n]{1,128})`), credType: TypePassword},
	{re: regexp.MustCompile(`(?im)^(?:[A-Za-z0-9.]{1,16} +)?AUTH(?:ENTICATE)? +PLAIN +([A-Za-z0-9+/]{8,}=*)`), credType: TypePassword},
	{re: regexp.MustCompile(`(?i)Authorization:\s*Bearer\s+([A-Za-z0-9\-._~+/]+=*)`), credType: TypeBearerToken},
	{re: regexp.MustCompile(`(?i)Authorization:\s*Basic\s+([A-Za-z0-9+/]+=*)`), credType: TypeBasicAuth},
	{re: regexp.MustCompile(`(?i)(?:api[_-]?key|apikey)\s*[=:]\s*([^\s&;"']{8,})`), credType: TypeAPIKey},
	{re: regexp.MustCompile(`(?i)(?:Set-Cookie|Cookie):[^\r\n]*?(?:^|[\s;])(?:session|sid|token|auth)\s*=\s*([^\s;]{8,})`), credType: TypeCookieSession},
	{re: regexp.MustCompile(`(AKIA[0-9A-Z]{16})`), credType: TypeAWSKey, validate: validAWSKey},
	{re: regexp.MustCompile(`(?i)-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|DSA\s+)?PRIVATE\s+KEY-----`), credType: TypePrivateKey},
	{re: regexp.MustCompile(`(?i)(?:postgres|mysql|mongodb)://[^\s/@:]+:[^\s/@]+@[^\s/]+`), credType: TypeDatabaseURI},
	// High-precision provider/token formats (low false-positive rate).
	{re: regexp.MustCompile(`(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`), credType: TypeJWT, validate: validJWT},
	{re: regexp.MustCompile(`(NTLMSSP\x00)`), credType: TypeNTLM},
	{re: regexp.MustCompile(`(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})`), credType: TypeGitHubToken},
	{re: regexp.MustCompile(`(xox[baprs]-[A-Za-z0-9-]{10,48})`), credType: TypeSlackToken},
	{re: regexp.MustCompile(`(AIza[0-9A-Za-z_-]{35})`), credType: TypeGoogleAPIKey},
	{re: regexp.MustCompile(`((?:sk|rk)_live_[0-9a-zA-Z]{24,})`), credType: TypeStripeKey},
	{re: regexp.MustCompile(`(https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,})`), credType: TypeSlackWebhook},
	// Generic catch-all, gated by entropy to reduce noise.
	{re: regexp.MustCompile(`(?i)(?:secret|token|access_token)\s*[=:]\s*([^\s&;"']{8,})`), credType: TypeGenericSecret, validate: highEntropy},
}

// validAWSKey checks the AKIA-prefixed access key id structure (20 chars total).
func validAWSKey(s string) bool {
	return len(s) == 20 && strings.HasPrefix(s, "AKIA")
}

// validJWT checks the token decodes as three base64url segments with a JSON
// header beginning "{" after decoding the first segment.
func validJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(hdr) == 0 || hdr[0] != '{' {
		return false
	}
	return strings.Contains(string(hdr), "alg")
}

// highEntropy gates the generic secret pattern: the captured value must look
// random enough (Shannon entropy >= 3.0 bits/char) to be a real secret.
func highEntropy(s string) bool {
	return shannonEntropy(s) >= 3.0
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	ent := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// Redact redacts a string, keeping at most `keep` leading characters.
// When len(value) <= keep, the entire value is masked so short secrets are
// never emitted in plaintext.
func Redact(value string, keep int) string {
	if len(value) == 0 {
		return ""
	}
	if keep <= 0 || len(value) <= keep {
		stars := len(value)
		if stars > 12 {
			stars = 12
		}
		return strings.Repeat("*", stars)
	}
	stars := len(value) - keep
	if stars > 12 {
		stars = 12
	}
	return value[:keep] + strings.Repeat("*", stars)
}

// DefaultMaxFindings caps stored findings when MaxFindings is not set (0 uses
// DefaultMaxFindings) to prevent unbounded memory growth during live capture.
const DefaultMaxFindings = 100_000

// CredentialDetector detects credentials and sensitive data in packet payloads.
type CredentialDetector struct {
	mu            sync.Mutex
	RedactEnabled bool
	MaxFindings   int
	Findings      []*CredentialFinding
}

// NewCredentialDetector creates a new detector.
func NewCredentialDetector(redact bool) *CredentialDetector {
	return &CredentialDetector{
		RedactEnabled: redact,
		MaxFindings:   DefaultMaxFindings,
		Findings:      nil,
	}
}

// ScanPayload scans raw payload bytes for credential patterns.
func (d *CredentialDetector) ScanPayload(payload []byte) []*CredentialFinding {
	var results []*CredentialFinding
	text := string(payload)

	for _, p := range patterns {
		matches := p.re.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range matches {
			valStart, valEnd := loc[0], loc[1]
			if len(loc) >= 4 && loc[2] >= 0 {
				// Has a capture group
				valStart, valEnd = loc[2], loc[3]
			}
			rawSecret := text[valStart:valEnd]

			// Apply per-pattern validation before redaction.
			if p.validate != nil && !p.validate(rawSecret) {
				continue
			}

			matchedStr := rawSecret
			if d.RedactEnabled {
				matchedStr = Redact(rawSecret, 4)
			}

			contextStart := loc[0] - 20
			if contextStart < 0 {
				contextStart = 0
			}
			contextEnd := loc[1] + 20
			if contextEnd > len(text) {
				contextEnd = len(text)
			}
			var contextOut string
			if d.RedactEnabled {
				// Replace the secret span inside the context window with its
				// redacted value so secrets near offset 0 cannot leak.
				prefix := text[contextStart:valStart]
				suffix := text[valEnd:contextEnd]
				contextOut = prefix + matchedStr + suffix
			} else {
				contextOut = text[contextStart:contextEnd]
			}

			finding := &CredentialFinding{
				CredentialType: p.credType,
				Severity:       SeverityMap[p.credType],
				MatchedValue:   matchedStr,
				Context:        contextOut,
			}
			results = append(results, finding)
		}
	}

	return results
}

// ScanPacket scans a parsed packet for credentials.
func (d *CredentialDetector) ScanPacket(packet *capture.ParsedPacket) []*CredentialFinding {
	if len(packet.Payload) == 0 {
		return nil
	}

	findings := d.ScanPayload(packet.Payload)

	for _, f := range findings {
		f.Timestamp = packet.Timestamp
		if packet.IP != nil {
			f.SrcIP = packet.IP.SrcIP
			f.DstIP = packet.IP.DstIP
		}
		if sp, dp, ok := packet.L4Ports(); ok {
			f.SrcPort = sp
			f.DstPort = dp
		}
	}

	if len(findings) > 0 {
		d.mu.Lock()
		maxF := d.MaxFindings
		if maxF <= 0 {
			maxF = DefaultMaxFindings
		}
		d.Findings = append(d.Findings, findings...)
		if len(d.Findings) > maxF {
			d.Findings = d.Findings[len(d.Findings)-maxF:]
		}
		d.mu.Unlock()
	}
	return findings
}

// ScanMany scans multiple packets for credentials.
func (d *CredentialDetector) ScanMany(packets []*capture.ParsedPacket) []*CredentialFinding {
	var allFindings []*CredentialFinding
	for _, pkt := range packets {
		allFindings = append(allFindings, d.ScanPacket(pkt)...)
	}
	return allFindings
}

// GetFindings returns all accumulated findings.
func (d *CredentialDetector) GetFindings() []*CredentialFinding {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := make([]*CredentialFinding, len(d.Findings))
	copy(result, d.Findings)
	return result
}

// Clear clears all accumulated findings.
func (d *CredentialDetector) Clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Findings = nil
}

// Stats returns finding statistics by type and severity.
func (d *CredentialDetector) Stats() map[string]interface{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	byType := make(map[string]int)
	bySeverity := make(map[string]int)
	for _, f := range d.Findings {
		byType[string(f.CredentialType)]++
		bySeverity[string(f.Severity)]++
	}
	return map[string]interface{}{
		"by_type":     byType,
		"by_severity": bySeverity,
		"total":       len(d.Findings),
	}
}
