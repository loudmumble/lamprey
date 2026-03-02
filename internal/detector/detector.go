// Package detector scans packet payloads for leaked credentials, API keys,
// tokens, and other sensitive data patterns commonly found in cleartext protocols.
package detector

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/loudmumble/lamprey/internal/capture"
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
		src = fmt.Sprintf("%s:%d", f.SrcIP, f.SrcPort)
	}
	if f.DstIP != "" {
		dst = fmt.Sprintf("%s:%d", f.DstIP, f.DstPort)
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
}

var patterns = []patternDef{
	{regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[=:]\s*([^\s&;"']{3,})`), TypePassword},
	{regexp.MustCompile(`(?i)Authorization:\s*Bearer\s+([A-Za-z0-9\-._~+/]+=*)`), TypeBearerToken},
	{regexp.MustCompile(`(?i)Authorization:\s*Basic\s+([A-Za-z0-9+/]+=*)`), TypeBasicAuth},
	{regexp.MustCompile(`(?i)(?:api[_-]?key|apikey)\s*[=:]\s*([^\s&;"']{8,})`), TypeAPIKey},
	{regexp.MustCompile(`(?i)(?:Set-Cookie|Cookie):\s*(?:session|sid|token|auth)\s*=\s*([^\s;]{8,})`), TypeCookieSession},
	{regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16})`), TypeAWSKey},
	{regexp.MustCompile(`(?i)-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----`), TypePrivateKey},
	{regexp.MustCompile(`(?i)(?:postgres|mysql|mongodb)://\S+:\S+@\S+`), TypeDatabaseURI},
	{regexp.MustCompile(`(?i)(?:secret|token|access_token)\s*[=:]\s*([^\s&;"']{8,})`), TypeGenericSecret},
}

// Redact redacts a string, keeping only the first `keep` characters.
func Redact(value string, keep int) string {
	if len(value) <= keep {
		return value
	}
	stars := len(value) - keep
	if stars > 12 {
		stars = 12
	}
	return value[:keep] + strings.Repeat("*", stars)
}

// CredentialDetector detects credentials and sensitive data in packet payloads.
type CredentialDetector struct {
	RedactEnabled bool
	Findings      []*CredentialFinding
}

// NewCredentialDetector creates a new detector.
func NewCredentialDetector(redact bool) *CredentialDetector {
	return &CredentialDetector{
		RedactEnabled: redact,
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
			var matchedStr string
			if len(loc) >= 4 && loc[2] >= 0 {
				// Has a capture group
				matchedStr = text[loc[2]:loc[3]]
			} else {
				matchedStr = text[loc[0]:loc[1]]
			}

			if d.RedactEnabled {
				matchedStr = Redact(matchedStr, 4)
			}

			contextStart := loc[0] - 20
			if contextStart < 0 {
				contextStart = 0
			}
			contextEnd := loc[1] + 20
			if contextEnd > len(text) {
				contextEnd = len(text)
			}
			contextRaw := text[contextStart:contextEnd]
			if d.RedactEnabled {
				contextRaw = Redact(contextRaw, 10)
			}

			finding := &CredentialFinding{
				CredentialType: p.credType,
				Severity:       SeverityMap[p.credType],
				MatchedValue:   matchedStr,
				Context:        contextRaw,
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
		if packet.TCP != nil {
			f.SrcPort = packet.TCP.SrcPort
			f.DstPort = packet.TCP.DstPort
		}
	}

	d.Findings = append(d.Findings, findings...)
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
	result := make([]*CredentialFinding, len(d.Findings))
	copy(result, d.Findings)
	return result
}

// Clear clears all accumulated findings.
func (d *CredentialDetector) Clear() {
	d.Findings = nil
}

// Stats returns finding statistics by type and severity.
func (d *CredentialDetector) Stats() map[string]interface{} {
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
