package scanner

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ParseSuricataRuleFull parses a Suricata/Snort rule into a full Rule supporting
// multiple content matches with relative modifiers (offset/depth/distance/
// within/nocase), pcre, and flowbits. Returns ok=false for blank/comment lines
// or rules with no usable criteria. This is a broad subset — unsupported
// keywords (byte_test, byte_jump, etc.) are ignored rather than erroring.
func ParseSuricataRuleFull(line string) (Rule, bool, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return Rule{}, false, nil
	}
	m := suricataOptionsRe.FindStringSubmatch(trimmed)
	if m == nil {
		return Rule{}, false, nil
	}
	opts := tokenizeOptions(m[1])

	rule := Rule{Severity: "medium"}
	if parenIdx := strings.Index(trimmed, "("); parenIdx > 0 {
		rule.Header = parseRuleHeader(trimmed[:parenIdx])
	}
	var cur *Content // content the modifiers apply to

	for _, opt := range opts {
		key, val := opt.key, opt.val
		switch key {
		case "msg":
			rule.Name = unquote(val)
		case "sid":
			rule.SID, _ = strconv.Atoi(val)
		case "priority":
			p, _ := strconv.Atoi(val)
			rule.Severity = suricataPriorityToSeverity(p)
		case "content":
			negated := false
			cv := strings.TrimSpace(val)
			if strings.HasPrefix(cv, "!") {
				negated = true
				cv = strings.TrimSpace(cv[1:])
			}
			pat, err := parseSuricataContent(unquote(cv))
			if err != nil {
				return Rule{}, false, err
			}
			rule.Contents = append(rule.Contents, Content{Pattern: pat, Negated: negated})
			cur = &rule.Contents[len(rule.Contents)-1]
		case "nocase":
			if cur != nil {
				cur.Nocase = true
			}
		case "offset":
			if cur != nil {
				cur.Offset, _ = strconv.Atoi(val)
			}
		case "depth":
			if cur != nil {
				cur.Depth, _ = strconv.Atoi(val)
			}
		case "distance":
			if cur != nil {
				cur.Distance, _ = strconv.Atoi(val)
				cur.HasDistance = true
			}
		case "within":
			if cur != nil {
				cur.Within, _ = strconv.Atoi(val)
				cur.HasWithin = true
			}
		case "pcre":
			re, err := compilePCRE(unquote(val))
			if err != nil {
				return Rule{}, false, fmt.Errorf("invalid pcre %s: %w", val, err)
			}
			if rule.PCRE == nil {
				rule.PCRE = re
			}
			rule.PCREs = append(rule.PCREs, re)
		case "flowbits":
			applyFlowbits(&rule, val)
		}
	}

	if len(rule.Contents) == 0 && rule.PCRE == nil && len(rule.PCREs) == 0 && len(rule.FlowbitsIsset) == 0 && len(rule.FlowbitsIsNotSet) == 0 {
		return Rule{}, false, nil
	}
	if rule.Name == "" {
		if rule.SID != 0 {
			rule.Name = fmt.Sprintf("sid:%d", rule.SID)
		} else {
			rule.Name = "suricata-rule"
		}
	}
	return rule, true, nil
}

// LoadSuricataRulesFull parses a ruleset into a RuleEngine.
func (e *RuleEngine) LoadSuricataRulesFull(data []byte) (int, error) {
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		r, ok, err := ParseSuricataRuleFull(line)
		if err != nil {
			return n, err
		}
		if !ok {
			continue
		}
		e.AddRule(r)
		n++
	}
	return n, nil
}

func applyFlowbits(rule *Rule, val string) {
	parts := strings.SplitN(val, ",", 2)
	action := strings.TrimSpace(parts[0])
	name := ""
	if len(parts) == 2 {
		name = strings.TrimSpace(parts[1])
	}
	switch action {
	case "set":
		rule.FlowbitsSet = append(rule.FlowbitsSet, name)
	case "unset":
		rule.FlowbitsUnset = append(rule.FlowbitsUnset, name)
	case "isset":
		rule.FlowbitsIsset = append(rule.FlowbitsIsset, name)
	case "isnotset":
		rule.FlowbitsIsNotSet = append(rule.FlowbitsIsNotSet, name)
	case "toggle":
		rule.FlowbitsToggle = append(rule.FlowbitsToggle, name)
	case "noalert":
		rule.NoAlert = true
	}
}

// compilePCRE converts a Suricata pcre value (/regex/flags) to a Go regexp.
// Go's regexp (RE2) covers the common case; unsupported flags are dropped.
func compilePCRE(v string) (*regexp.Regexp, error) {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '/' {
		return nil, fmt.Errorf("bad pcre %q", v)
	}
	end := strings.LastIndex(v, "/")
	if end <= 0 {
		return nil, fmt.Errorf("bad pcre %q", v)
	}
	body := v[1:end]
	flags := v[end+1:]
	var goFlags string
	for _, f := range flags {
		switch f {
		case 'i':
			goFlags += "i"
		case 's':
			goFlags += "s"
		case 'm':
			goFlags += "m"
		}
	}
	if goFlags != "" {
		body = "(?" + goFlags + ")" + body
	}
	return regexp.Compile(body)
}

type optToken struct{ key, val string }

// tokenizeOptions splits a Suricata option body into key[:value] tokens,
// honoring quoted strings (so ';' inside content:"..." is not a separator).
func tokenizeOptions(body string) []optToken {
	var toks []optToken
	var cur strings.Builder
	inQuote := false
	flush := func() {
		s := strings.TrimSpace(cur.String())
		cur.Reset()
		if s == "" {
			return
		}
		if i := strings.Index(s, ":"); i >= 0 {
			toks = append(toks, optToken{key: strings.TrimSpace(s[:i]), val: strings.TrimSpace(s[i+1:])})
		} else {
			toks = append(toks, optToken{key: s})
		}
	}
	for i := 0; i < len(body); i++ {
		ch := body[i]
		switch {
		case ch == '\\' && inQuote && i+1 < len(body):
			cur.WriteByte(ch)
			i++
			cur.WriteByte(body[i])
		case ch == '"':
			inQuote = !inQuote
			cur.WriteByte(ch)
		case ch == ';' && !inQuote:
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return toks
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
