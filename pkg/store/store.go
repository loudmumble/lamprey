// Package store provides simple, dependency-free persistence: an append-only
// JSON-Lines file of analysis records that can be appended to and queried later.
// This keeps historical sessions without a CGO database driver.
package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Record is one stored entry: a timestamp, a kind, and an arbitrary payload.
type Record struct {
	Time    time.Time              `json:"time"`
	Kind    string                 `json:"kind"`
	Source  string                 `json:"source,omitempty"`
	Payload map[string]interface{} `json:"payload"`
}

// Store is an append-only JSONL file.
type Store struct {
	path string
}

// Open returns a Store backed by path (created on first append).
func Open(path string) *Store { return &Store{path: path} }

// Append writes one record as a JSON line.
func (s *Store) Append(rec Record) error {
	if rec.Time.IsZero() {
		rec.Time = time.Now().UTC()
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer f.Close()
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return nil
}

// Load reads all records from the store. A missing file yields an empty slice.
func (s *Store) Load() ([]Record, error) {
	f, err := os.Open(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var recs []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			return recs, fmt.Errorf("parse record: %w", err)
		}
		recs = append(recs, r)
	}
	return recs, sc.Err()
}

// FilterByKind returns records of a given kind.
func (s *Store) FilterByKind(kind string) ([]Record, error) {
	all, err := s.Load()
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, r := range all {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out, nil
}
