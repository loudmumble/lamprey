// Package filter implements a small, pure-Go packet-filter language evaluated
// against already-parsed packets. It is intentionally a readable subset of
// tcpdump syntax — enough to scope a live capture without a libpcap/BPF
// dependency.
//
// Grammar (case-insensitive keywords, terms joined by "and"/"or"):
//
//	tcp | udp | ip | ip6
//	port N            (src or dst transport port)
//	src port N | dst port N
//	host A            (src or dst IP equals A)
//	src host A | dst host A
//	not <term>
//
// Example: "tcp and port 443 and not host 10.0.0.1"
package filter

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/loudmumble/lamprey/pkg/capture"
)

// Filter is a compiled predicate over parsed packets. Groups are OR-joined;
// terms within a group are AND-joined.
type Filter struct {
	groups [][]term
}

type term struct {
	negate bool
	kind   string // "tcp","udp","ip","ip6","port","srcport","dstport","host","srchost","dsthost"
	num    int
	str    string
}

// Compile parses an expression into a Filter. An empty expression matches all.
func Compile(expr string) (*Filter, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return &Filter{}, nil
	}
	f := &Filter{}
	for _, orPart := range splitKeyword(expr, "or") {
		var group []term
		toks := tokenize(orPart)
		i := 0
		for i < len(toks) {
			if strings.EqualFold(toks[i], "and") {
				i++
				continue
			}
			t, consumed, err := parseTerm(toks[i:])
			if err != nil {
				return nil, err
			}
			group = append(group, t)
			i += consumed
		}
		if len(group) == 0 {
			return nil, fmt.Errorf("filter: empty clause in %q", expr)
		}
		f.groups = append(f.groups, group)
	}
	return f, nil
}

func canonicalHost(raw string) string {
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return raw
}

func parseTerm(toks []string) (term, int, error) {
	var t term
	idx := 0
	if strings.EqualFold(toks[idx], "not") {
		t.negate = true
		idx++
		if idx >= len(toks) {
			return t, 0, fmt.Errorf("filter: 'not' with no term")
		}
	}
	kw := strings.ToLower(toks[idx])
	switch kw {
	case "tcp", "udp", "ip", "ip6":
		t.kind = kw
		return t, idx + 1, nil
	case "src", "dst":
		if idx+2 >= len(toks) {
			return t, 0, fmt.Errorf("filter: %q needs 'port N' or 'host A'", kw)
		}
		sub := strings.ToLower(toks[idx+1])
		val := toks[idx+2]
		switch sub {
		case "port":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > 65535 {
				return t, 0, fmt.Errorf("filter: bad port %q", val)
			}
			t.kind = kw + "port"
			t.num = n
		case "host":
			t.kind = kw + "host"
			t.str = canonicalHost(val)
		default:
			return t, 0, fmt.Errorf("filter: expected port/host after %q", kw)
		}
		return t, idx + 3, nil
	case "port":
		if idx+1 >= len(toks) {
			return t, 0, fmt.Errorf("filter: 'port' needs a number")
		}
		n, err := strconv.Atoi(toks[idx+1])
		if err != nil || n < 0 || n > 65535 {
			return t, 0, fmt.Errorf("filter: bad port %q", toks[idx+1])
		}
		t.kind = "port"
		t.num = n
		return t, idx + 2, nil
	case "host":
		if idx+1 >= len(toks) {
			return t, 0, fmt.Errorf("filter: 'host' needs an address")
		}
		t.kind = "host"
		t.str = canonicalHost(toks[idx+1])
		return t, idx + 2, nil
	default:
		return t, 0, fmt.Errorf("filter: unknown term %q", toks[idx])
	}
}

// Match reports whether the packet satisfies the filter.
func (f *Filter) Match(p *capture.ParsedPacket) bool {
	if len(f.groups) == 0 {
		return true
	}
	for _, group := range f.groups {
		all := true
		for _, t := range group {
			if !t.eval(p) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func (t term) eval(p *capture.ParsedPacket) bool {
	res := t.match(p)
	if t.negate {
		return !res
	}
	return res
}

func (t term) match(p *capture.ParsedPacket) bool {
	switch t.kind {
	case "tcp":
		return p.TCP != nil
	case "udp":
		return p.UDP != nil
	case "ip":
		return p.IP != nil && p.IP.Version == 4
	case "ip6":
		return p.IP != nil && p.IP.Version == 6
	case "port":
		s, d, ok := p.L4Ports()
		return ok && (s == t.num || d == t.num)
	case "srcport":
		s, _, ok := p.L4Ports()
		return ok && s == t.num
	case "dstport":
		_, d, ok := p.L4Ports()
		return ok && d == t.num
	case "host":
		return p.IP != nil && (p.IP.SrcIP == t.str || p.IP.DstIP == t.str)
	case "srchost":
		return p.IP != nil && p.IP.SrcIP == t.str
	case "dsthost":
		return p.IP != nil && p.IP.DstIP == t.str
	}
	return false
}

func tokenize(s string) []string {
	return strings.Fields(s)
}

// splitKeyword splits s on a whitespace-delimited keyword (case-insensitive).
func splitKeyword(s, kw string) []string {
	toks := strings.Fields(s)
	var parts []string
	var cur []string
	for _, tok := range toks {
		if strings.EqualFold(tok, kw) {
			parts = append(parts, strings.Join(cur, " "))
			cur = nil
			continue
		}
		cur = append(cur, tok)
	}
	parts = append(parts, strings.Join(cur, " "))
	return parts
}
