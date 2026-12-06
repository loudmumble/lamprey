// Package scanner is a high-performance multi-pattern IDS signature engine. It
// compiles all registered signatures into Aho-Corasick automata (one
// case-sensitive, one case-insensitive) so an arbitrary number of signatures is
// matched in a single linear pass over each payload. Signatures can be added
// programmatically, loaded from a YAML/JSON rule file, or imported from a subset
// of the Suricata/Snort rule language.
package scanner

import (
	"bytes"
	"sync"
)

// Signature represents an IDS rule for packet/stream scanning.
type Signature struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description" yaml:"description"`
	Pattern     []byte `json:"-" yaml:"-"`
	PatternHex  string `json:"pattern_hex" yaml:"hex,omitempty"`
	Severity    string `json:"severity" yaml:"severity"` // low, medium, high, critical
	Nocase      bool   `json:"nocase,omitempty" yaml:"nocase,omitempty"`
	Offset      int    `json:"offset,omitempty" yaml:"offset,omitempty"` // match must start at >= Offset
	Depth       int    `json:"depth,omitempty" yaml:"depth,omitempty"`   // match must end at <= Offset+Depth (0 = unlimited)
}

// Finding represents a signature match found during a scan.
type Finding struct {
	SignatureName string `json:"signature_name"`
	Severity      string `json:"severity"`
	Description   string `json:"description"`
	Offset        int    `json:"offset"`
	SrcIP         string `json:"src_ip,omitempty"`
	DstIP         string `json:"dst_ip,omitempty"`
}

// Summary returns a structured summary of the finding (implements the reporter
// SummaryItem interface).
func (f *Finding) Summary() map[string]interface{} {
	return map[string]interface{}{
		"signature": f.SignatureName,
		"severity":  f.Severity,
		"offset":    f.Offset,
		"src_ip":    f.SrcIP,
		"dst_ip":    f.DstIP,
	}
}

// Scanner matches payloads against registered signatures.
type Scanner struct {
	Signatures []Signature
	mu         sync.RWMutex

	dirty      bool
	hasCI      bool
	csAuto     *automaton // case-sensitive patterns
	ciAuto     *automaton // case-insensitive patterns (built on lowercased bytes)
	ciPatterns [][]byte   // precomputed lowercased patterns parallel to Signatures
}

// NewScanner creates an empty Scanner.
func NewScanner() *Scanner {
	return &Scanner{dirty: true}
}

// AddSignature registers a signature and marks the automata for rebuild.
func (s *Scanner) AddSignature(sig Signature) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Signatures = append(s.Signatures, sig)
	s.dirty = true
}

// RemoveSignature removes the first signature matching name and marks the
// automata for rebuild. Returns true if a signature was removed.
func (s *Scanner) RemoveSignature(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sig := range s.Signatures {
		if sig.Name == name {
			s.Signatures = append(s.Signatures[:i], s.Signatures[i+1:]...)
			s.dirty = true
			return true
		}
	}
	return false
}

// ListSignatures returns a snapshot copy of all registered signatures.
func (s *Scanner) ListSignatures() []Signature {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Signature, len(s.Signatures))
	copy(out, s.Signatures)
	return out
}

// ClearSignatures removes all signatures.
func (s *Scanner) ClearSignatures() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Signatures = nil
	s.dirty = true
}

// Count returns the number of registered signatures.
func (s *Scanner) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.Signatures)
}

func toLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// rebuild compiles the automata from the current signature set. Caller holds the
// write lock.
func (s *Scanner) rebuild() {
	cs := newAutomaton()
	ci := newAutomaton()
	ciPats := make([][]byte, len(s.Signatures))
	hasCI := false
	for i, sig := range s.Signatures {
		if len(sig.Pattern) == 0 {
			continue
		}
		if sig.Nocase {
			lp := toLower(sig.Pattern)
			ciPats[i] = lp
			ci.add(lp, i)
			hasCI = true
		} else {
			cs.add(sig.Pattern, i)
		}
	}
	cs.build()
	ci.build()
	s.csAuto = cs
	s.ciAuto = ci
	s.ciPatterns = ciPats
	s.hasCI = hasCI
	s.dirty = false
}

func (s *Scanner) ensureBuilt() {
	s.mu.RLock()
	if !s.dirty {
		s.mu.RUnlock()
		return
	}
	s.mu.RUnlock()
	s.mu.Lock()
	if s.dirty {
		s.rebuild()
	}
	s.mu.Unlock()
}

// linearThreshold is the signature count below which an all-occurrence linear
// scan (using Go's optimized bytes.Index) beats the Aho-Corasick automaton.
// Benchmarks show the automaton wins decisively only once many patterns exist.
const linearThreshold = 64

// ScanPayload scans data and returns one Finding per signature occurrence,
// respecting nocase/offset/depth modifiers. It adaptively chooses the faster
// matching strategy based on the number of signatures.
func (s *Scanner) ScanPayload(data []byte) []Finding {
	s.ensureBuilt()
	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.Signatures) <= linearThreshold {
		return s.scanLinearAllLocked(data)
	}

	var findings []Finding
	collect := func(matches []acMatch) {
		for _, m := range matches {
			sig := s.Signatures[m.ID]
			if !modifiersOK(sig, m.Start, len(sig.Pattern)) {
				continue
			}
			findings = append(findings, Finding{
				SignatureName: sig.Name,
				Severity:      sig.Severity,
				Description:   sig.Description,
				Offset:        m.Start,
			})
		}
	}
	if s.csAuto != nil {
		collect(s.csAuto.scan(data))
	}
	if s.ciAuto != nil && s.hasCI {
		collect(s.ciAuto.scan(toLower(data)))
	}
	return findings
}

// scanLinearAllLocked finds every occurrence of each signature (including
// overlapping) via bytes.Index. Caller holds the read lock. Behaviorally
// equivalent to the automaton path; faster for small rule sets.
func (s *Scanner) scanLinearAllLocked(data []byte) []Finding {
	var findings []Finding
	var lower []byte
	if s.hasCI {
		lower = toLower(data)
	}
	for i, sig := range s.Signatures {
		if len(sig.Pattern) == 0 {
			continue
		}
		hay, needle := data, sig.Pattern
		if sig.Nocase {
			hay = lower
			if i < len(s.ciPatterns) && s.ciPatterns[i] != nil {
				needle = s.ciPatterns[i]
			} else {
				needle = toLower(sig.Pattern)
			}
		}
		for idx := 0; idx <= len(hay)-len(needle); {
			off := bytes.Index(hay[idx:], needle)
			if off < 0 {
				break
			}
			pos := idx + off
			if modifiersOK(sig, pos, len(sig.Pattern)) {
				findings = append(findings, Finding{
					SignatureName: sig.Name,
					Severity:      sig.Severity,
					Description:   sig.Description,
					Offset:        pos,
				})
			}
			idx = pos + 1 // allow overlapping matches, matching automaton semantics
		}
	}
	return findings
}

func modifiersOK(sig Signature, start, patLen int) bool {
	if start < sig.Offset {
		return false
	}
	if sig.Depth > 0 && start+patLen > sig.Offset+sig.Depth {
		return false
	}
	return true
}

// scanLinear is a simple reference matcher kept for cross-checking the
// automaton in tests (single bytes.Index per signature).
func (s *Scanner) scanLinear(data []byte) []Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var findings []Finding
	for _, sig := range s.Signatures {
		if len(sig.Pattern) == 0 {
			continue
		}
		hay, needle := data, sig.Pattern
		if sig.Nocase {
			hay, needle = toLower(data), toLower(sig.Pattern)
		}
		off := bytes.Index(hay, needle)
		if off >= 0 && modifiersOK(sig, off, len(sig.Pattern)) {
			findings = append(findings, Finding{
				SignatureName: sig.Name, Severity: sig.Severity,
				Description: sig.Description, Offset: off,
			})
		}
	}
	return findings
}
