package scanner

import (
	"bytes"
	"sync"
)

// Signature represents a security rule for packet scanning.
type Signature struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Pattern     []byte `json:"-"`
	PatternHex  string `json:"pattern_hex"`
	Severity    string `json:"severity"` // "low", "medium", "high", "critical"
}

// Scanner handles multi-pattern signature matching in packet payloads.
type Scanner struct {
	Signatures []Signature
	mu         sync.RWMutex
}

// NewScanner creates a new Scanner instance.
func NewScanner() *Scanner {
	return &Scanner{
		Signatures: make([]Signature, 0),
	}
}

// AddSignature adds a new signature to the scanner.
func (s *Scanner) AddSignature(sig Signature) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Signatures = append(s.Signatures, sig)
}

// Finding represents a match found during a scan.
type Finding struct {
	SignatureName string `json:"signature_name"`
	Severity      string `json:"severity"`
	Description   string `json:"description"`
	Offset        int    `json:"offset"`
}

// ScanPayload scans a raw byte slice for any registered signatures.
func (s *Scanner) ScanPayload(data []byte) []Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var findings []Finding
	for _, sig := range s.Signatures {
		if len(sig.Pattern) == 0 {
			continue
		}
		
		offset := bytes.Index(data, sig.Pattern)
		if offset != -1 {
			findings = append(findings, Finding{
				SignatureName: sig.Name,
				Severity:      sig.Severity,
				Description:   sig.Description,
				Offset:        offset,
			})
		}
	}
	return findings
}

// ClearSignatures removes all signatures from the scanner.
func (s *Scanner) ClearSignatures() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Signatures = make([]Signature, 0)
}
