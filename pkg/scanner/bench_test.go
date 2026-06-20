package scanner

import (
	"bytes"
	"fmt"
	"testing"
)

func benchPayload() []byte {
	return bytes.Repeat([]byte("GET /index.html?q=test HTTP/1.1\r\nUser-Agent: x\r\n\r\n"), 40)
}

// Small rule set: adaptive ScanPayload uses the linear (bytes.Index) path.
func BenchmarkScanSmallRuleset(b *testing.B) {
	s := NewScanner().WithDefaults()
	payload := benchPayload()
	s.ScanPayload(payload)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.ScanPayload(payload)
	}
}

// Large rule set: adaptive ScanPayload uses the Aho-Corasick automaton, which
// scans in a single pass regardless of pattern count.
func BenchmarkScanLargeRuleset(b *testing.B) {
	s := NewScanner()
	for i := 0; i < 1000; i++ {
		s.AddSignature(Signature{Name: fmt.Sprintf("p%d", i), Pattern: []byte(fmt.Sprintf("SIG_%06d_END", i)), Severity: "low"})
	}
	payload := benchPayload()
	s.ScanPayload(payload)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.ScanPayload(payload)
	}
}

// Reference: linear scan at large pattern count (what the automaton replaces).
func BenchmarkLinearReferenceLarge(b *testing.B) {
	s := NewScanner()
	for i := 0; i < 1000; i++ {
		s.AddSignature(Signature{Name: fmt.Sprintf("p%d", i), Pattern: []byte(fmt.Sprintf("SIG_%06d_END", i)), Severity: "low"})
	}
	payload := benchPayload()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.scanLinear(payload)
	}
}
