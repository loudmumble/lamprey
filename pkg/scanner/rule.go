package scanner

import (
	"bytes"
	"regexp"
	"sync"
)

// This file adds a richer rule engine on top of the fast single-pattern scanner:
// multiple `content` matches with relative positioning (offset/depth/distance/
// within), PCRE, and stateful `flowbits`. It complements the Aho-Corasick path
// (which stays the fast first-line filter for simple content rules).

// Content is one content match within a Rule, with its modifiers.
type Content struct {
	Pattern     []byte
	Nocase      bool
	Offset      int // absolute start (bytes from payload start)
	Depth       int // 0 = unlimited; match must end within Offset+Depth
	Distance    int // relative to previous content's end
	Within      int // 0 = unlimited; match must end within prevEnd+Distance+Within
	HasDistance bool
	HasWithin   bool
}

// Rule is a compiled multi-criteria signature.
type Rule struct {
	Name          string
	SID           int
	Severity      string
	Contents      []Content
	PCRE          *regexp.Regexp
	FlowbitsIsset []string // all must be set for the rule to fire
	FlowbitsSet   []string // set when the rule's content/pcre criteria match
	NoAlert       bool     // flowbits:noalert — match (set bits) but don't report
}

// RuleHit is a reported rule match.
type RuleHit struct {
	Name     string `json:"name"`
	SID      int    `json:"sid"`
	Severity string `json:"severity"`
	Offset   int    `json:"offset"`
}

// matchContents checks all content modifiers in order against payload, returning
// the end offset of the last match and whether all matched.
func (r *Rule) matchContents(payload []byte) (int, bool) {
	prevEnd := 0
	firstOffset := -1
	for i, c := range r.Contents {
		hay, needle := payload, c.Pattern
		if c.Nocase {
			hay, needle = bytes.ToLower(payload), bytes.ToLower(c.Pattern)
		}
		start := c.Offset
		if i > 0 && c.HasDistance {
			start = prevEnd + c.Distance
		}
		if start < 0 {
			start = 0
		}
		if start > len(hay) {
			return 0, false
		}
		// Upper bound on where the match may end.
		limit := len(hay)
		if c.HasWithin {
			limit = prevEnd + c.Distance + c.Within
		} else if c.Depth > 0 {
			limit = c.Offset + c.Depth
		}
		if limit > len(hay) {
			limit = len(hay)
		}
		if start > limit {
			return 0, false
		}
		idx := bytes.Index(hay[start:limit], needle)
		if idx < 0 {
			return 0, false
		}
		matchStart := start + idx
		prevEnd = matchStart + len(needle)
		if firstOffset < 0 {
			firstOffset = matchStart
		}
	}
	if firstOffset < 0 {
		firstOffset = 0
	}
	return firstOffset, true
}

// RuleEngine evaluates advanced rules with per-flow flowbits state.
type RuleEngine struct {
	Rules []Rule
	mu    sync.Mutex
	flows map[string]map[string]bool // flowKey -> set flowbits
}

// NewRuleEngine creates an engine.
func NewRuleEngine() *RuleEngine {
	return &RuleEngine{flows: map[string]map[string]bool{}}
}

// AddRule registers a rule.
func (e *RuleEngine) AddRule(r Rule) { e.Rules = append(e.Rules, r) }

// Count returns the number of rules.
func (e *RuleEngine) Count() int { return len(e.Rules) }

func (e *RuleEngine) bits(flowKey string) map[string]bool {
	if e.flows[flowKey] == nil {
		e.flows[flowKey] = map[string]bool{}
	}
	return e.flows[flowKey]
}

// Scan evaluates every rule against payload in the context of flowKey (for
// flowbits state). Rules whose criteria match set their flowbits; matches that
// are not noalert and satisfy flowbits-isset are returned.
func (e *RuleEngine) Scan(payload []byte, flowKey string) []RuleHit {
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.bits(flowKey)

	var hits []RuleHit
	for _, r := range e.Rules {
		// flowbits:isset preconditions.
		ok := true
		for _, b := range r.FlowbitsIsset {
			if !state[b] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		offset, matched := 0, true
		if len(r.Contents) > 0 {
			offset, matched = r.matchContents(payload)
		}
		if matched && r.PCRE != nil {
			matched = r.PCRE.Match(payload)
		}
		if !matched {
			continue
		}
		// Criteria satisfied: apply flowbits sets.
		for _, b := range r.FlowbitsSet {
			state[b] = true
		}
		if r.NoAlert {
			continue
		}
		hits = append(hits, RuleHit{Name: r.Name, SID: r.SID, Severity: r.Severity, Offset: offset})
	}
	return hits
}

// Reset clears per-flow flowbits state.
func (e *RuleEngine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.flows = map[string]map[string]bool{}
}
