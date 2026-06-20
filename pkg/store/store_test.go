package store

import (
	"path/filepath"
	"testing"
)

func TestAppendAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	s := Open(path)
	if err := s.Append(Record{Kind: "analysis", Source: "a.pcap", Payload: map[string]interface{}{"packets": 3}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(Record{Kind: "scan", Source: "b.pcap", Payload: map[string]interface{}{"matches": 2}}); err != nil {
		t.Fatal(err)
	}
	recs, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
	if recs[0].Kind != "analysis" || recs[0].Time.IsZero() {
		t.Errorf("first record wrong: %+v", recs[0])
	}
}

func TestFilterByKind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.jsonl")
	s := Open(path)
	s.Append(Record{Kind: "analysis", Payload: map[string]interface{}{}})
	s.Append(Record{Kind: "scan", Payload: map[string]interface{}{}})
	s.Append(Record{Kind: "analysis", Payload: map[string]interface{}{}})
	got, err := s.FilterByKind("analysis")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 analysis records, got %d", len(got))
	}
}

func TestLoadMissingFile(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "does-not-exist.jsonl"))
	recs, err := s.Load()
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if len(recs) != 0 {
		t.Errorf("expected empty, got %d", len(recs))
	}
}
