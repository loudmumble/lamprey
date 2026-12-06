package scanner

import (
	"net"
	"strconv"
	"strings"
)

// PacketMeta supplies L3/L4 packet metadata for matching Suricata rule headers.
type PacketMeta struct {
	Proto   string // "tcp", "udp", "icmp", etc.
	SrcIP   string
	DstIP   string
	SrcPort int
	DstPort int
}

type ipClause struct {
	negate bool
	any    bool
	ip     net.IP
	cidr   *net.IPNet
}

// IPSpec matches an IP address against a Suricata IP specification
// (any, IP, CIDR, !negation, or [list,...]).
type IPSpec struct {
	clauses []ipClause
}

func parseIPSpec(raw string) IPSpec {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "any") || strings.HasPrefix(raw, "$") {
		return IPSpec{} // empty = matches any
	}
	outerNeg := false
	if strings.HasPrefix(raw, "!") {
		outerNeg = true
		raw = strings.TrimSpace(raw[1:])
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	var spec IPSpec
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		neg := outerNeg
		if strings.HasPrefix(tok, "!") {
			neg = !neg
			tok = strings.TrimSpace(tok[1:])
		}
		if strings.EqualFold(tok, "any") || strings.HasPrefix(tok, "$") {
			spec.clauses = append(spec.clauses, ipClause{negate: neg, any: true})
			continue
		}
		if strings.Contains(tok, "/") {
			if _, ipnet, err := net.ParseCIDR(tok); err == nil {
				spec.clauses = append(spec.clauses, ipClause{negate: neg, cidr: ipnet})
			}
			continue
		}
		if ip := net.ParseIP(tok); ip != nil {
			spec.clauses = append(spec.clauses, ipClause{negate: neg, ip: ip})
		}
	}
	return spec
}

func (s IPSpec) Matches(ipStr string) bool {
	if len(s.clauses) == 0 {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	hasPos := false
	posMatch := false
	for _, c := range s.clauses {
		hit := c.any || (c.cidr != nil && c.cidr.Contains(ip)) || (c.ip != nil && c.ip.Equal(ip))
		if c.negate {
			if hit {
				return false
			}
		} else {
			hasPos = true
			if hit {
				posMatch = true
			}
		}
	}
	if hasPos {
		return posMatch
	}
	return true
}

type portClause struct {
	negate bool
	any    bool
	lo, hi int
}

// PortSpec matches a transport port against a Suricata port specification
// (any, 80, 1024:65535, :1024, 1024:, !80, [80,443]).
type PortSpec struct {
	clauses []portClause
}

func parsePortSpec(raw string) PortSpec {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "any") || strings.HasPrefix(raw, "$") {
		return PortSpec{}
	}
	outerNeg := false
	if strings.HasPrefix(raw, "!") {
		outerNeg = true
		raw = strings.TrimSpace(raw[1:])
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	var spec PortSpec
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		neg := outerNeg
		if strings.HasPrefix(tok, "!") {
			neg = !neg
			tok = strings.TrimSpace(tok[1:])
		}
		if strings.EqualFold(tok, "any") || strings.HasPrefix(tok, "$") {
			spec.clauses = append(spec.clauses, portClause{negate: neg, any: true})
			continue
		}
		if i := strings.Index(tok, ":"); i >= 0 {
			lo, hi := 0, 65535
			if s := strings.TrimSpace(tok[:i]); s != "" {
				if v, err := strconv.Atoi(s); err == nil {
					lo = v
				}
			}
			if s := strings.TrimSpace(tok[i+1:]); s != "" {
				if v, err := strconv.Atoi(s); err == nil {
					hi = v
				}
			}
			spec.clauses = append(spec.clauses, portClause{negate: neg, lo: lo, hi: hi})
			continue
		}
		if v, err := strconv.Atoi(tok); err == nil {
			spec.clauses = append(spec.clauses, portClause{negate: neg, lo: v, hi: v})
		}
	}
	return spec
}

func (s PortSpec) Matches(port int) bool {
	if len(s.clauses) == 0 {
		return true
	}
	hasPos := false
	posMatch := false
	for _, c := range s.clauses {
		hit := c.any || (port >= c.lo && port <= c.hi)
		if c.negate {
			if hit {
				return false
			}
		} else {
			hasPos = true
			if hit {
				posMatch = true
			}
		}
	}
	if hasPos {
		return posMatch
	}
	return true
}

// RuleHeader holds parsed Suricata header constraints (proto, IPs, ports, direction).
type RuleHeader struct {
	Proto         string // normalized lowercase ("tcp","udp","icmp","ip","http","dns","tls")
	SrcIP         IPSpec
	SrcPort       PortSpec
	DstIP         IPSpec
	DstPort       PortSpec
	Bidirectional bool
}

// parseRuleHeader parses the portion of a Suricata rule preceding the first '('.
// Example: "alert tcp $HOME_NET any -> 10.0.0.0/8 [80,443]"
func parseRuleHeader(prefix string) *RuleHeader {
	toks := tokenizeHeader(prefix)
	if len(toks) < 7 {
		return nil
	}
	// action(0) proto(1) srcIP(2) srcPort(3) dir(4) dstIP(5) dstPort(6)
	proto := strings.ToLower(toks[1])
	dir := toks[4]
	if dir != "->" && dir != "<>" {
		return nil
	}
	return &RuleHeader{
		Proto:         proto,
		SrcIP:         parseIPSpec(toks[2]),
		SrcPort:       parsePortSpec(toks[3]),
		DstIP:         parseIPSpec(toks[5]),
		DstPort:       parsePortSpec(toks[6]),
		Bidirectional: dir == "<>",
	}
}

// tokenizeHeader splits whitespace while keeping bracketed lists like [80, 443] intact.
func tokenizeHeader(s string) []string {
	var toks []string
	var cur strings.Builder
	depth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '[':
			depth++
			cur.WriteByte(ch)
		case ch == ']':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(ch)
		case (ch == ' ' || ch == '\t') && depth == 0:
			if cur.Len() > 0 {
				toks = append(toks, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks
}

func protoMatches(ruleProto, pktProto string) bool {
	if ruleProto == "" || ruleProto == "ip" || ruleProto == "any" || pktProto == "" {
		return true
	}
	pktProto = strings.ToLower(pktProto)
	switch ruleProto {
	case "http", "tls", "ssh", "ftp", "smtp":
		return pktProto == "tcp" || pktProto == ruleProto
	case "dns":
		return pktProto == "udp" || pktProto == "tcp" || pktProto == "dns"
	default:
		return ruleProto == pktProto
	}
}

// Matches reports whether meta satisfies the rule header constraints.
// If h == nil or meta == nil, returns true (backward-compatible payload-only scan).
func (h *RuleHeader) Matches(meta *PacketMeta) bool {
	if h == nil || meta == nil {
		return true
	}
	if !protoMatches(h.Proto, meta.Proto) {
		return false
	}
	fwd := h.SrcIP.Matches(meta.SrcIP) && h.SrcPort.Matches(meta.SrcPort) &&
		h.DstIP.Matches(meta.DstIP) && h.DstPort.Matches(meta.DstPort)
	if fwd {
		return true
	}
	if h.Bidirectional {
		return h.SrcIP.Matches(meta.DstIP) && h.SrcPort.Matches(meta.DstPort) &&
			h.DstIP.Matches(meta.SrcIP) && h.DstPort.Matches(meta.SrcPort)
	}
	return false
}
