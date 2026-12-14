// Package ioc matches observed network artifacts (IPs, domains, file hashes)
// against locally loaded indicator-of-compromise lists. Feeds are local files
// only — no network egress — so matching stays offline and deterministic.
package ioc

import (
	"net"
	"regexp"
	"strings"
)

// Type classifies an indicator.
type Type string

const (
	TypeIP     Type = "ip"
	TypeDomain Type = "domain"
	TypeHash   Type = "hash"
	TypeJA3    Type = "ja3"
	TypeJA4    Type = "ja4"
)

var ja4Pattern = regexp.MustCompile(`^[tq][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// Match is an IOC hit.
type Match struct {
	Indicator string `json:"indicator"`
	Type      Type   `json:"type"`
	Source    string `json:"source,omitempty"`
}

// Summary implements the reporter SummaryItem interface.
func (m Match) Summary() map[string]interface{} {
	return map[string]interface{}{
		"severity":  "high",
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
	ja3s    map[string]string
	ja4s    map[string]string
}

// New creates an empty DB.
func New() *DB {
	return &DB{
		ips:     map[string]string{},
		domains: map[string]string{},
		hashes:  map[string]string{},
		ja3s:    map[string]string{},
		ja4s:    map[string]string{},
	}
}

// Count returns the total number of indicators.
func (db *DB) Count() int {
	return len(db.ips) + len(db.domains) + len(db.hashes) + len(db.ja3s) + len(db.ja4s)
}

// Add inserts an indicator, classifying it by format unless a type is given.
func (db *DB) Add(indicator, source string) {
	indicator = strings.TrimSpace(indicator)
	if indicator == "" {
		return
	}
	lower := strings.ToLower(indicator)
	if strings.HasPrefix(lower, "ja3:") {
		h := strings.TrimSpace(lower[4:])
		if isHex(h) && len(h) == 32 {
			db.ja3s[h] = source
		}
		return
	}
	if strings.HasPrefix(lower, "ja4:") {
		h := strings.TrimSpace(lower[4:])
		if h != "" {
			db.ja4s[h] = source
		}
		return
	}
	switch classify(indicator) {
	case TypeIP:
		if parsed := net.ParseIP(indicator); parsed != nil {
			indicator = parsed.String()
		}
		db.ips[indicator] = source
	case TypeJA4:
		db.ja4s[lower] = source
	case TypeHash:
		db.hashes[lower] = source
	default:
		db.domains[strings.TrimSuffix(lower, ".")] = source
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
	key := ip
	if parsed := net.ParseIP(ip); parsed != nil {
		key = parsed.String()
	}
	if src, ok := db.ips[key]; ok {
		return Match{Indicator: key, Type: TypeIP, Source: src}, true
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

// MatchJA3 returns a match if ja3 (32-char hex MD5) is in the JA3 or MD5 hash table.
func (db *DB) MatchJA3(ja3 string) (Match, bool) {
	key := strings.ToLower(strings.TrimSpace(ja3))
	if src, ok := db.ja3s[key]; ok {
		return Match{Indicator: key, Type: TypeJA3, Source: src}, true
	}
	if len(key) == 32 {
		if src, ok := db.hashes[key]; ok {
			return Match{Indicator: key, Type: TypeJA3, Source: src}, true
		}
	}
	return Match{}, false
}

// MatchJA4 returns a match if ja4 is a known malicious/tracked JA4 fingerprint.
func (db *DB) MatchJA4(ja4 string) (Match, bool) {
	key := strings.ToLower(strings.TrimSpace(ja4))
	if src, ok := db.ja4s[key]; ok {
		return Match{Indicator: key, Type: TypeJA4, Source: src}, true
	}
	return Match{}, false
}

func classify(s string) Type {
	if net.ParseIP(s) != nil {
		return TypeIP
	}
	if ja4Pattern.MatchString(strings.ToLower(s)) {
		return TypeJA4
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
