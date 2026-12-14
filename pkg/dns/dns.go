// Package dns parses DNS messages (over UDP or TCP) and applies heuristics for
// DNS tunneling and DGA (domain-generation-algorithm) detection. Parsing is
// tolerant: malformed or truncated messages yield what could be decoded plus an
// error, never a panic.
package dns

import (
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
)

// QType values relevant to detection heuristics.
const (
	TypeA     = 1
	TypeNS    = 2
	TypeCNAME = 5
	TypeNULL  = 10
	TypeTXT   = 16
	TypeAAAA  = 28
)

// TypeName returns a human-readable record type name.
func TypeName(t int) string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeNULL:
		return "NULL"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

// Question is a single DNS question.
type Question struct {
	Name  string `json:"name"`
	QType int    `json:"qtype"`
	Class int    `json:"class"`
}

// ResourceRecord is a decoded DNS answer record (A/AAAA/CNAME/TXT/NS).
type ResourceRecord struct {
	Name  string `json:"name"`
	Type  int    `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"` // IP for A/AAAA, target for CNAME/NS, text for TXT
}

// Message is a parsed DNS message (header, questions, and decoded answers).
type Message struct {
	ID          int              `json:"id"`
	Response    bool             `json:"response"`
	Opcode      int              `json:"opcode"`
	RCode       int              `json:"rcode"`
	Questions   []Question       `json:"questions"`
	Answers     []ResourceRecord `json:"answers,omitempty"`
	AnswerCount int              `json:"answer_count"`
	NSCount     int              `json:"ns_count"`
	AddtlCount  int              `json:"additional_count"`
}

// IsNXDomain reports whether the message is a non-existent-domain response.
func (m *Message) IsNXDomain() bool { return m.Response && m.RCode == 3 }

// ResolvedIPs returns the A/AAAA addresses from the answer section.
func (m *Message) ResolvedIPs() []string {
	var ips []string
	for _, a := range m.Answers {
		if a.Type == TypeA || a.Type == TypeAAAA {
			ips = append(ips, a.Value)
		}
	}
	return ips
}

var errShort = errors.New("dns: message too short")

// Parse decodes a DNS message from payload bytes.
func Parse(payload []byte) (*Message, error) {
	if len(payload) < 12 {
		return nil, errShort
	}
	be16 := func(b []byte) int { return int(b[0])<<8 | int(b[1]) }
	flags := be16(payload[2:4])
	m := &Message{
		ID:          be16(payload[0:2]),
		Response:    flags&0x8000 != 0,
		Opcode:      (flags >> 11) & 0xF,
		RCode:       flags & 0xF,
		AnswerCount: be16(payload[6:8]),
		NSCount:     be16(payload[8:10]),
		AddtlCount:  be16(payload[10:12]),
	}
	qdCount := be16(payload[4:6])

	offset := 12
	for i := 0; i < qdCount; i++ {
		name, next, err := readName(payload, offset)
		if err != nil {
			return m, err
		}
		if next+4 > len(payload) {
			return m, errShort
		}
		m.Questions = append(m.Questions, Question{
			Name:  name,
			QType: be16(payload[next : next+2]),
			Class: be16(payload[next+2 : next+4]),
		})
		offset = next + 4
	}

	// Decode the answer section (best-effort; stops on malformed data).
	for i := 0; i < m.AnswerCount; i++ {
		rr, next, err := readRecord(payload, offset)
		if err != nil {
			break
		}
		m.Answers = append(m.Answers, rr)
		offset = next
	}
	return m, nil
}

func readRecord(data []byte, offset int) (ResourceRecord, int, error) {
	be16 := func(b []byte) int { return int(b[0])<<8 | int(b[1]) }
	name, next, err := readName(data, offset)
	if err != nil {
		return ResourceRecord{}, 0, err
	}
	if next+10 > len(data) {
		return ResourceRecord{}, 0, errShort
	}
	rr := ResourceRecord{
		Name: name,
		Type: be16(data[next : next+2]),
		TTL:  uint32(data[next+4])<<24 | uint32(data[next+5])<<16 | uint32(data[next+6])<<8 | uint32(data[next+7]),
	}
	rdLen := be16(data[next+8 : next+10])
	rdStart := next + 10
	if rdStart+rdLen > len(data) {
		return ResourceRecord{}, 0, errShort
	}
	rdata := data[rdStart : rdStart+rdLen]
	switch rr.Type {
	case TypeA:
		if len(rdata) == 4 {
			rr.Value = fmt.Sprintf("%d.%d.%d.%d", rdata[0], rdata[1], rdata[2], rdata[3])
		}
	case TypeAAAA:
		if len(rdata) == 16 {
			rr.Value = net.IP(rdata).String()
		}
	case TypeCNAME, TypeNS:
		if v, _, e := readName(data, rdStart); e == nil {
			rr.Value = v
		}
	case TypeTXT:
		var parts []string
		for off := 0; off < len(rdata); {
			tlen := int(rdata[off])
			off++
			if off+tlen > len(rdata) {
				break
			}
			parts = append(parts, string(rdata[off:off+tlen]))
			off += tlen
		}
		rr.Value = strings.Join(parts, "")
	}
	return rr, rdStart + rdLen, nil
}

// readName decodes a (possibly compressed) DNS name starting at offset and
// returns the dotted name plus the offset just past the name in the wire data
// (following the first pointer, per the DNS spec).
func readName(data []byte, offset int) (string, int, error) {
	const (
		maxNameLen  = 255 // RFC 1035 §2.3.4
		maxLabelLen = 63
		maxJumps    = 128
	)
	var labels []string
	totalLen := 0
	jumps := 0
	pos := offset
	jumped := false
	afterPtr := offset
	for {
		if pos >= len(data) {
			return "", 0, errShort
		}
		b := int(data[pos])
		if b == 0 {
			pos++
			if !jumped {
				afterPtr = pos
			}
			return strings.Join(labels, "."), afterPtr, nil
		}
		if b&0xC0 == 0xC0 { // compression pointer
			if pos+1 >= len(data) {
				return "", 0, errShort
			}
			jumps++
			if jumps > maxJumps {
				return "", 0, errors.New("dns: name pointer loop")
			}
			ptr := (b&0x3F)<<8 | int(data[pos+1])
			if !jumped {
				afterPtr = pos + 2
			}
			if ptr >= len(data) {
				return "", 0, errShort
			}
			pos = ptr
			jumped = true
			continue
		}
		if b&0xC0 != 0 { // RFC 1035: reserved label type bits 01 / 10
			return "", 0, errors.New("dns: invalid label length bits")
		}
		if b > maxLabelLen {
			return "", 0, errors.New("dns: label too long")
		}
		// Normal label.
		start := pos + 1
		end := start + b
		if end > len(data) {
			return "", 0, errShort
		}
		totalLen += b + 1
		if totalLen > maxNameLen {
			return "", 0, errors.New("dns: name exceeds 255 bytes")
		}
		labels = append(labels, string(data[start:end]))
		pos = end
	}
}

// --- Detection heuristics -------------------------------------------------

// FindingType classifies a DNS detection.
type FindingType string

const (
	FindingTunneling FindingType = "dns_tunneling"
	FindingDGA       FindingType = "dns_dga"
)

// Finding is a suspicious DNS observation.
type Finding struct {
	Type    FindingType `json:"type"`
	Domain  string      `json:"domain"`
	QType   string      `json:"qtype"`
	Score   float64     `json:"score"`
	Reason  string      `json:"reason"`
	Entropy float64     `json:"entropy"`
}

// Summary returns a structured summary of the finding (implements the reporter
// SummaryItem interface).
func (f *Finding) Summary() map[string]interface{} {
	return map[string]interface{}{
		"type":     string(f.Type),
		"severity": f.Severity(),
		"domain":   f.Domain,
		"qtype":    f.QType,
		"score":    f.Score,
		"entropy":  f.Entropy,
		"reason":   f.Reason,
	}
}

// Severity returns the finding severity: tunneling and DGA are high-signal
// threats; DNS-over-HTTPS use is policy-relevant but often benign.
func (f *Finding) Severity() string {
	if f.Type == FindingDoH {
		return "medium"
	}
	return "high"
}

// Detector applies tunneling/DGA heuristics. Thresholds are exported for tuning.
type Detector struct {
	// Tunneling thresholds.
	MaxNameLen  int // total qname length above which tunneling is suspected
	MaxLabelLen int // single-label length above which tunneling is suspected
	// DGA thresholds.
	DGAMinLen  int     // minimum SLD label length to consider
	DGAEntropy float64 // entropy (bits/char) above which DGA is suspected
}

// NewDetector returns a Detector with sensible defaults derived from common
// tunneling tools (iodine/dnscat encode data in long, high-entropy labels).
func NewDetector() *Detector {
	return &Detector{
		MaxNameLen:  52,
		MaxLabelLen: 40,
		DGAMinLen:   12,
		DGAEntropy:  3.6,
	}
}

// Inspect runs heuristics over a parsed message and returns any findings.
func (d *Detector) Inspect(m *Message) []*Finding {
	var out []*Finding
	for _, q := range m.Questions {
		if f := d.checkTunneling(q); f != nil {
			out = append(out, f)
		}
		if f := d.checkDGA(q); f != nil {
			out = append(out, f)
		}
	}
	return out
}

func (d *Detector) checkTunneling(q Question) *Finding {
	name := strings.TrimSuffix(q.Name, ".")
	if name == "" {
		return nil
	}
	longestLabel := 0
	for _, l := range strings.Split(name, ".") {
		if len(l) > longestLabel {
			longestLabel = len(l)
		}
	}
	ent := ShannonEntropy(strings.ReplaceAll(name, ".", ""))
	tunnelType := q.QType == TypeTXT || q.QType == TypeNULL || q.QType == TypeCNAME

	switch {
	case len(name) > d.MaxNameLen && ent > 3.0:
		return &Finding{Type: FindingTunneling, Domain: name, QType: TypeName(q.QType),
			Score: clamp(float64(len(name))/80.0, 0.4, 1.0), Entropy: round(ent),
			Reason: fmt.Sprintf("long qname (%d bytes) with high entropy (%.2f)", len(name), ent)}
	case longestLabel > d.MaxLabelLen:
		return &Finding{Type: FindingTunneling, Domain: name, QType: TypeName(q.QType),
			Score: 0.7, Entropy: round(ent),
			Reason: fmt.Sprintf("oversized label (%d bytes)", longestLabel)}
	case tunnelType && len(name) > 40 && ent > 3.5:
		return &Finding{Type: FindingTunneling, Domain: name, QType: TypeName(q.QType),
			Score: 0.6, Entropy: round(ent),
			Reason: fmt.Sprintf("%s record carrying high-entropy payload", TypeName(q.QType))}
	}
	return nil
}

func (d *Detector) checkDGA(q Question) *Finding {
	name := strings.TrimSuffix(q.Name, ".")
	sld := secondLevelLabel(name)
	if len(sld) < d.DGAMinLen {
		return nil
	}
	ent := ShannonEntropy(sld)
	if ent < d.DGAEntropy {
		return nil
	}
	// DGA domains tend to have few vowels and a high consonant/digit ratio.
	if vowelRatio(sld) > 0.34 {
		return nil // looks pronounceable; likely legitimate
	}
	score := clamp((ent-d.DGAEntropy)/1.5+0.5, 0.5, 1.0)
	return &Finding{Type: FindingDGA, Domain: name, QType: TypeName(q.QType),
		Score: round(score), Entropy: round(ent),
		Reason: fmt.Sprintf("high-entropy low-vowel label %q (entropy %.2f)", sld, ent)}
}

// ShannonEntropy returns the Shannon entropy (bits per character) of s.
func ShannonEntropy(s string) float64 {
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

func secondLevelLabel(name string) string {
	parts := strings.Split(name, ".")
	if len(parts) >= 2 {
		return parts[len(parts)-2]
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return ""
}

func vowelRatio(s string) float64 {
	if s == "" {
		return 0
	}
	v := 0
	for _, c := range strings.ToLower(s) {
		switch c {
		case 'a', 'e', 'i', 'o', 'u':
			v++
		}
	}
	return float64(v) / float64(len(s))
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func round(v float64) float64 { return math.Round(v*1000) / 1000 }
