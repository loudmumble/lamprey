package scanner

import (
	"bytes"
	"fmt"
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
	Negated     bool // content:!"..." — pattern must NOT appear in the window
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
	Name             string
	SID              int
	Severity         string
	Header           *RuleHeader // optional L3/L4 header constraints
	Contents         []Content
	PCRE             *regexp.Regexp   // first PCRE (retained for backward compatibility)
	PCREs            []*regexp.Regexp // all PCREs (every one must match)
	FlowbitsIsset    []string         // all must be set for the rule to fire
	FlowbitsIsNotSet []string         // none may be set for the rule to fire
	FlowbitsSet      []string         // set when the rule's content/pcre criteria match
	FlowbitsUnset    []string         // cleared when the rule's criteria match
	FlowbitsToggle   []string         // inverted when the rule's criteria match
	NoAlert          bool             // flowbits:noalert — match (set bits) but don't report
}

// RuleHit is a reported rule match.
type RuleHit struct {
	Name     string `json:"name"`
	SID      int    `json:"sid"`
	Severity string `json:"severity"`
	Offset   int    `json:"offset"`
}

// DefaultMaxFlowbitsFlows caps the number of tracked flowbit flow keys to
// prevent unbounded memory growth during long-running captures.
const DefaultMaxFlowbitsFlows = 10_000

// matchContents checks all content modifiers in order against payload,
// backtracking across multiple occurrences of earlier contents if a later
// relative constraint (distance/within) fails.
func (r *Rule) matchContents(payload []byte) (int, bool) {
	if len(r.Contents) == 0 {
		return 0, true
	}
	var lowerPayload []byte
	for _, c := range r.Contents {
		if c.Nocase {
			lowerPayload = toLower(payload)
			break
		}
	}
	return r.matchContentAt(payload, lowerPayload, 0, 0)
}

func (r *Rule) matchContentAt(payload, lowerPayload []byte, idx, prevEnd int) (int, bool) {
	if idx >= len(r.Contents) {
		return 0, true
	}
	c := r.Contents[idx]
	hay, needle := payload, c.Pattern
	if c.Nocase {
		hay, needle = lowerPayload, toLower(c.Pattern)
	}
	if len(needle) == 0 {
		return r.matchContentAt(payload, lowerPayload, idx+1, prevEnd)
	}

	start := c.Offset
	if idx > 0 && (c.HasDistance || c.HasWithin) {
		start = prevEnd + c.Distance
	}
	if start < 0 {
		start = 0
	}
	if start > len(hay) {
		return 0, false
	}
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
		if c.Negated {
			// Empty window cannot contain negated pattern; continue with prevEnd unchanged.
			return r.matchContentAt(payload, lowerPayload, idx+1, prevEnd)
		}
		return 0, false
	}

	if c.Negated {
		if bytes.Index(hay[start:limit], needle) >= 0 {
			return 0, false
		}
		return r.matchContentAt(payload, lowerPayload, idx+1, prevEnd)
	}

	searchPos := start
	for searchPos <= limit-len(needle) {
		rel := bytes.Index(hay[searchPos:limit], needle)
		if rel < 0 {
			return 0, false
		}
		matchStart := searchPos + rel
		matchEnd := matchStart + len(needle)
		if idx == len(r.Contents)-1 {
			return matchStart, true
		}
		if _, ok := r.matchContentAt(payload, lowerPayload, idx+1, matchEnd); ok {
			return matchStart, true
		}
		searchPos = matchStart + 1
	}
	return 0, false
}

// FlowBitsKey returns a direction-independent flow identifier for flowbits
// state. Suricata flowbits are per-flow (both directions share the same bits),
// so a bit set by a client request must be visible when scanning the server's
// response; keying by a directional 5-tuple would make isset never fire.
func FlowBitsKey(proto, srcIP string, srcPort int, dstIP string, dstPort int) string {
	a := fmt.Sprintf("%s|%d", srcIP, srcPort)
	b := fmt.Sprintf("%s|%d", dstIP, dstPort)
	if b < a {
		a, b = b, a
	}
	return proto + "/" + a + "<>" + b
}

// RuleEngine evaluates advanced rules with per-flow flowbits state.
type RuleEngine struct {
	Rules    []Rule
	MaxFlows int
	mu       sync.Mutex
	flows    map[string]map[string]bool // flowKey -> set flowbits
	order    []string
}

// NewRuleEngine creates an engine.
func NewRuleEngine() *RuleEngine {
	return &RuleEngine{
		MaxFlows: DefaultMaxFlowbitsFlows,
		flows:    map[string]map[string]bool{},
	}
}

// AddRule registers a rule.
func (e *RuleEngine) AddRule(r Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Rules = append(e.Rules, r)
}

// Count returns the number of rules.
func (e *RuleEngine) Count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.Rules)
}

func (e *RuleEngine) getOrCreateBitsLocked(flowKey string) map[string]bool {
	if st := e.flows[flowKey]; st != nil {
		return st
	}
	maxFlows := e.MaxFlows
	if maxFlows <= 0 {
		maxFlows = DefaultMaxFlowbitsFlows
	}
	if len(e.flows) >= maxFlows && len(e.order) > 0 {
		oldest := e.order[0]
		e.order = e.order[1:]
		delete(e.flows, oldest)
	}
	st := map[string]bool{}
	e.flows[flowKey] = st
	e.order = append(e.order, flowKey)
	return st
}

// Scan evaluates every rule against payload in the context of flowKey (for
// flowbits state) without L3/L4 header filtering.
func (e *RuleEngine) Scan(payload []byte, flowKey string) []RuleHit {
	return e.ScanWithMeta(payload, flowKey, nil)
}

// ScanWithMeta evaluates every rule against payload, enforcing Rule.Header
// constraints against meta when both are non-nil.
func (e *RuleEngine) ScanWithMeta(payload []byte, flowKey string, meta *PacketMeta) []RuleHit {
	return e.scan(payload, flowKey, meta, true)
}

// EvaluateWithMeta is ScanWithMeta without flowbits side effects: rules are
// checked against the flow's current bits, but set/unset/toggle are not
// applied. Use it to re-scan data whose flowbits effects were already applied
// in packet order (e.g. a live reassembled stream flushed after its packets
// were scanned), so a late replay cannot restore a bit a later packet cleared.
func (e *RuleEngine) EvaluateWithMeta(payload []byte, flowKey string, meta *PacketMeta) []RuleHit {
	return e.scan(payload, flowKey, meta, false)
}

func (e *RuleEngine) scan(payload []byte, flowKey string, meta *PacketMeta, applyBits bool) []RuleHit {
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.flows[flowKey] // read-only lookup until a rule modifies a bit

	var hits []RuleHit
	for _, r := range e.Rules {
		if !r.Header.Matches(meta) {
			continue
		}
		// flowbits:isset / isnotset preconditions.
		ok := true
		for _, b := range r.FlowbitsIsset {
			if state == nil || !state[b] {
				ok = false
				break
			}
		}
		if ok {
			for _, b := range r.FlowbitsIsNotSet {
				if state != nil && state[b] {
					ok = false
					break
				}
			}
		}
		if !ok {
			continue
		}
		offset, matched := 0, true
		if len(r.Contents) > 0 {
			offset, matched = r.matchContents(payload)
		}
		if matched {
			if len(r.PCREs) > 0 {
				for _, re := range r.PCREs {
					if re != nil && !re.Match(payload) {
						matched = false
						break
					}
				}
			} else if r.PCRE != nil {
				matched = r.PCRE.Match(payload)
			}
		}
		if !matched {
			continue
		}
		// Criteria satisfied: apply flowbits mutations.
		if applyBits && (len(r.FlowbitsSet) > 0 || len(r.FlowbitsUnset) > 0 || len(r.FlowbitsToggle) > 0) {
			if state == nil {
				state = e.getOrCreateBitsLocked(flowKey)
			}
			for _, b := range r.FlowbitsSet {
				state[b] = true
			}
			for _, b := range r.FlowbitsUnset {
				delete(state, b)
			}
			for _, b := range r.FlowbitsToggle {
				if state[b] {
					delete(state, b)
				} else {
					state[b] = true
				}
			}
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
	e.order = nil
}
