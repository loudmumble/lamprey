package scanner

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Suricata/Snort rule support here is a deliberate, documented SUBSET:
//   - the rule header (action/proto/addrs/ports/direction) is ignored;
//   - the first `content` keyword supplies the pattern (with |hex| byte escapes);
//   - `nocase`, `offset`, `depth`, `msg`, `sid`, and `priority` are honored.
// Rules using pcre, byte_test, multiple contents with relative modifiers, etc.,
// are parsed for their first content only. Unsupported constructs never error —
// they are simply not applied. Rules whose meaning depends on flowbits state
// (flowbits:noalert / isset / isnotset) are skipped entirely: matching them on
// their first content alone would raise alerts the rule author explicitly
// suppressed or gated. Use the advanced engine (`--suricata`) for those.

var (
	suricataOptionsRe = regexp.MustCompile(`\((.*)\)\s*$`)
	contentRe         = regexp.MustCompile(`content:"((?:[^"\\]|\\.)*)"`)
	msgRe             = regexp.MustCompile(`msg:"((?:[^"\\]|\\.)*)"`)
	offsetRe          = regexp.MustCompile(`offset:\s*(\d+)`)
	depthRe           = regexp.MustCompile(`depth:\s*(\d+)`)
	sidRe             = regexp.MustCompile(`sid:\s*(\d+)`)
	priorityRe        = regexp.MustCompile(`priority:\s*(\d+)`)
)

// parseSuricataContent decodes a content string, expanding |AA BB| hex escapes.
func parseSuricataContent(s string) ([]byte, error) {
	var out []byte
	inHex := false
	i := 0
	for i < len(s) {
		c := s[i]
		if c == '|' {
			inHex = !inHex
			i++
			continue
		}
		if inHex {
			// read hex pairs until closing '|', skipping spaces
			if c == ' ' {
				i++
				continue
			}
			if i+1 >= len(s) {
				return nil, fmt.Errorf("truncated hex in content")
			}
			b, err := strconv.ParseUint(s[i:i+2], 16, 8)
			if err != nil {
				return nil, fmt.Errorf("bad hex %q: %w", s[i:i+2], err)
			}
			out = append(out, byte(b))
			i += 2
			continue
		}
		if c == '\\' && i+1 < len(s) {
			// escaped literal (\" \\ \;)
			out = append(out, s[i+1])
			i += 2
			continue
		}
		out = append(out, c)
		i++
	}
	return out, nil
}

func suricataPriorityToSeverity(p int) string {
	switch {
	case p <= 1:
		return "critical"
	case p == 2:
		return "high"
	case p == 3:
		return "medium"
	default:
		return "low"
	}
}

// ParseSuricataRule parses a single rule line into a Signature. Returns ok=false
// (with nil error) for blank/comment lines or rules without a usable content.
func ParseSuricataRule(line string) (Signature, bool, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return Signature{}, false, nil
	}
	opts := suricataOptionsRe.FindStringSubmatch(trimmed)
	if opts == nil {
		return Signature{}, false, nil
	}
	body := opts[1]

	cm := contentRe.FindStringSubmatch(body)
	if cm == nil {
		return Signature{}, false, nil // no content keyword — skip
	}
	// Gate before decoding content: a content form the decoder rejects must
	// not abort loading for a rule that is skipped anyway.
	toks := tokenizeOptions(body)
	for _, tok := range toks {
		if tok.key == "flowbits" && flowbitsGatesAlert(tok.val) {
			return Signature{}, false, nil
		}
	}
	pat, err := parseSuricataContent(cm[1])
	if err != nil {
		return Signature{}, false, err
	}
	if len(pat) == 0 {
		return Signature{}, false, nil
	}

	sig := Signature{Pattern: pat, Severity: "medium"}
	// Check option tokens so "nocase" inside msg:"..." does not false-trigger.
	for _, tok := range toks {
		if tok.key == "nocase" {
			sig.Nocase = true
			break
		}
	}
	if m := msgRe.FindStringSubmatch(body); m != nil {
		sig.Name = m[1]
		sig.Description = m[1]
	}
	if m := offsetRe.FindStringSubmatch(body); m != nil {
		sig.Offset, _ = strconv.Atoi(m[1])
	}
	if m := depthRe.FindStringSubmatch(body); m != nil {
		sig.Depth, _ = strconv.Atoi(m[1])
	}
	if m := priorityRe.FindStringSubmatch(body); m != nil {
		p, _ := strconv.Atoi(m[1])
		sig.Severity = suricataPriorityToSeverity(p)
	}
	if sig.Name == "" {
		if m := sidRe.FindStringSubmatch(body); m != nil {
			sig.Name = "sid:" + m[1]
		} else {
			sig.Name = "suricata-rule"
		}
	}
	return sig, true, nil
}

// flowbitsGatesAlert reports whether a flowbits option suppresses or gates the
// rule's alert (noalert, isset, isnotset), which the subset cannot evaluate.
func flowbitsGatesAlert(val string) bool {
	cmd := strings.ToLower(strings.TrimSpace(strings.SplitN(val, ",", 2)[0]))
	return cmd == "noalert" || cmd == "isset" || cmd == "isnotset"
}

// LoadSuricataRules parses a multi-line Suricata ruleset and registers every
// rule that yields a usable content signature. Returns the count loaded.
func (s *Scanner) LoadSuricataRules(data []byte) (int, error) {
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		sig, ok, err := ParseSuricataRule(line)
		if err != nil {
			return n, err
		}
		if !ok {
			continue
		}
		s.AddSignature(sig)
		n++
	}
	return n, nil
}
