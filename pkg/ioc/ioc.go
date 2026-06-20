// Package ioc matches observed network artifacts (IPs, domains, file hashes)
// against locally loaded indicator-of-compromise lists. Feeds are local files
// only — no network egress — so matching stays offline and deterministic.
package ioc

import (
	"net"
	"strings"
)

// Type classifies an indicator.
type Type string

const (
	TypeIP     Type = "ip"
	TypeDomain Type = "domain"
	TypeHash   Type = "hash"
)

// Match is an IOC hit.
type Match struct {
	Indicator string `json:"indicator"`
	Type      Type   `json:"type"`
	Source    string `json:"source,omitempty"`
}

// Summary implements the reporter SummaryItem interface.
func (m Match) Summary() map[string]interface{} {
	return map[string]interface{}{
		"indicator": m.Indicator,
		"type":      string(m.Type),
		"source":    m.Source,
	}
}

// DB is a set of indicators.
type DB struct {
	ips     map[string]string
	domains map[string]string
	hashes  map[string]string
}

// New creates an empty DB.
func New() *DB {
	return &DB{
		ips:     map[string]string{},
		domains: map[string]string{},
		hashes:  map[string]string{},
	}
}

// Count returns the total number of indicators.
func (db *DB) Count() int { return len(db.ips) + len(db.domains) + len(db.hashes) }

// Add inserts an indicator, classifying it by format unless a type is given.
func (db *DB) Add(indicator, source string) {
	indicator = strings.TrimSpace(indicator)
	if indicator == "" {
		return
	}
	switch classify(indicator) {
	case TypeIP:
		db.ips[indicator] = source
	case TypeHash:
		db.hashes[strings.ToLower(indicator)] = source
	default:
		db.domains[strings.ToLower(strings.TrimSuffix(indicator, "."))] = source
	}
}

// Load parses indicator data: one indicator per line, optional "value,source"
// or "value source"; lines beginning with # are comments.
func (db *DB) Load(data []byte) int {
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		indicator, source := line, ""
		if i := strings.IndexAny(line, ", \t"); i >= 0 {
			indicator = strings.TrimSpace(line[:i])
			source = strings.TrimSpace(line[i+1:])
		}
		db.Add(indicator, source)
		n++
	}
	return n
}

// MatchIP returns a match if ip is a known indicator.
func (db *DB) MatchIP(ip string) (Match, bool) {
	if src, ok := db.ips[ip]; ok {
		return Match{Indicator: ip, Type: TypeIP, Source: src}, true
	}
	return Match{}, false
}

// MatchDomain returns a match if name or any of its parent domains is known.
func (db *DB) MatchDomain(name string) (Match, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		if src, ok := db.domains[candidate]; ok {
			return Match{Indicator: candidate, Type: TypeDomain, Source: src}, true
		}
	}
	return Match{}, false
}

// MatchHash returns a match if hash (any case) is a known indicator.
func (db *DB) MatchHash(hash string) (Match, bool) {
	if src, ok := db.hashes[strings.ToLower(hash)]; ok {
		return Match{Indicator: hash, Type: TypeHash, Source: src}, true
	}
	return Match{}, false
}

func classify(s string) Type {
	if net.ParseIP(s) != nil {
		return TypeIP
	}
	if isHex(s) && (len(s) == 32 || len(s) == 40 || len(s) == 64) {
		return TypeHash
	}
	return TypeDomain
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}
