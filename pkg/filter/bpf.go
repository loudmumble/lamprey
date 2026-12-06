package filter

import (
	"strconv"
	"strings"

	"golang.org/x/net/bpf"
)

// CompileBPF compiles a useful subset of the filter language to a classic BPF
// program (for in-kernel filtering via SO_ATTACH_FILTER on an Ethernet socket).
// Supported shapes: "ip", "tcp", "udp", "port N", and "<tcp|udp> and port N"
// (optionally combined with "ip"). Non-"ip" filters match both IPv4 and IPv6
// frames; anything unsupported or conflicting returns ok=false so the caller
// falls back to the userspace matcher.
func CompileBPF(expr string) ([]bpf.RawInstruction, bool) {
	toks := strings.Fields(strings.ToLower(strings.TrimSpace(expr)))
	if len(toks) == 0 {
		return nil, false
	}
	proto := "" // "tcp" | "udp" | ""
	port := -1
	ipv4Only := false

	for i := 0; i < len(toks); i++ {
		switch toks[i] {
		case "and":
			continue
		case "tcp":
			if proto != "" && proto != "tcp" {
				return nil, false // conflicting protocol (e.g. "tcp and udp")
			}
			proto = "tcp"
		case "udp":
			if proto != "" && proto != "udp" {
				return nil, false // conflicting protocol
			}
			proto = "udp"
		case "ip":
			ipv4Only = true
		case "port":
			if i+1 >= len(toks) {
				return nil, false
			}
			p, err := strconv.Atoi(toks[i+1])
			if err != nil || p < 0 || p > 65535 {
				return nil, false
			}
			if port >= 0 && port != p {
				return nil, false // conflicting port (e.g. "port 80 and port 443")
			}
			port = p
			i++
		default:
			return nil, false // unsupported term
		}
	}
	if !ipv4Only && proto == "" && port < 0 {
		return nil, false
	}

	const accept = 262144 // snaplen
	var ins []bpf.Instruction
	switch {
	case proto != "" && port >= 0:
		ins = bpfProtoPort(proto, port, ipv4Only, accept)
	case proto != "":
		ins = bpfProtoOnly(proto, ipv4Only, accept)
	case port >= 0:
		ins = bpfPortAny(port, ipv4Only, accept)
	default: // "ip" only
		ins = bpfIPv4Only(accept)
	}

	raw, err := bpf.Assemble(ins)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func protoNum(proto string) uint32 {
	if proto == "udp" {
		return 17
	}
	return 6
}

// bpfIPv4Only accepts Ethernet IPv4 frames.
func bpfIPv4Only(accept uint32) []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                           // 0 ethertype
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x0800, SkipTrue: 1}, // 1 not IPv4 -> reject(3)
		bpf.RetConstant{Val: accept},                                 // 2
		bpf.RetConstant{Val: 0},                                      // 3
	}
}

// bpfProtoOnly accepts IPv4 (and IPv6 unless ipv4Only) packets of proto.
func bpfProtoOnly(proto string, ipv4Only bool, accept uint32) []bpf.Instruction {
	pn := protoNum(proto)
	if ipv4Only {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: 12, Size: 2},                           // 0 ethertype
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x0800, SkipTrue: 3}, // 1 not IPv4 -> reject(5)
			bpf.LoadAbsolute{Off: 23, Size: 1},                           // 2 IPv4 proto
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: pn, SkipTrue: 1},     // 3 wrong proto -> reject(5)
			bpf.RetConstant{Val: accept},                                 // 4
			bpf.RetConstant{Val: 0},                                      // 5
		}
	}
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                                         // 0 ethertype
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: 1},                  // 1 IPv4 -> 3
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86DD, SkipTrue: 2, SkipFalse: 5},    // 2 IPv6 -> 5, else -> 8
		bpf.LoadAbsolute{Off: 23, Size: 1},                                         // 3 IPv4 proto
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: pn, SkipTrue: 2, SkipFalse: 3},        // 4 match -> 7, else -> 8
		bpf.LoadAbsolute{Off: 20, Size: 1},                                         // 5 IPv6 next header
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: pn, SkipTrue: 1},                   // 6 wrong -> 8
		bpf.RetConstant{Val: accept},                                               // 7
		bpf.RetConstant{Val: 0},                                                    // 8
	}
}

// bpfPortAny accepts TCP/UDP packets where src or dst port == port.
// Skips non-first IPv4 fragments before reading L4 ports.
func bpfPortAny(port int, ipv4Only bool, accept uint32) []bpf.Instruction {
	p := uint32(port)
	if ipv4Only {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: 12, Size: 2},                           // 0 ethertype
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x0800, SkipTrue: 11}, // 1 not IPv4 -> 13
			bpf.LoadAbsolute{Off: 23, Size: 1},                           // 2 IPv4 proto
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 1},         // 3 tcp -> 5
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 17, SkipTrue: 8},     // 4 not udp -> 13
			bpf.LoadAbsolute{Off: 20, Size: 2},                           // 5 flags+frag offset
			bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 6},  // 6 fragment -> 13
			bpf.LoadMemShift{Off: 14},                                    // 7 X = IHL*4
			bpf.LoadIndirect{Off: 14, Size: 2},                           // 8 src port
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 2},         // 9 match -> 12
			bpf.LoadIndirect{Off: 16, Size: 2},                           // 10 dst port
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: p, SkipTrue: 1},      // 11 no match -> 13
			bpf.RetConstant{Val: accept},                                 // 12
			bpf.RetConstant{Val: 0},                                      // 13
		}
	}
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                                        // 0 ethertype
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: 1},                 // 1 IPv4 -> 3
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86DD, SkipTrue: 10, SkipFalse: 18}, // 2 IPv6 -> 13, else -> 21
		bpf.LoadAbsolute{Off: 23, Size: 1},                                        // 3 IPv4 proto
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 1},                      // 4 tcp -> 6
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 17, SkipTrue: 15},                 // 5 not udp -> 21
		bpf.LoadAbsolute{Off: 20, Size: 2},                                        // 6 flags+frag
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 13},              // 7 fragment -> 21
		bpf.LoadMemShift{Off: 14},                                                 // 8 X = IHL*4
		bpf.LoadIndirect{Off: 14, Size: 2},                                        // 9 src port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 9},                      // 10 match -> 20
		bpf.LoadIndirect{Off: 16, Size: 2},                                        // 11 dst port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 7, SkipFalse: 8},        // 12 match -> 20, else -> 21
		bpf.LoadAbsolute{Off: 20, Size: 1},                                        // 13 IPv6 next header
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 1},                      // 14 tcp -> 16
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 17, SkipTrue: 5},                  // 15 not udp -> 21
		bpf.LoadAbsolute{Off: 54, Size: 2},                                        // 16 IPv6 src port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 2},                      // 17 match -> 20
		bpf.LoadAbsolute{Off: 56, Size: 2},                                        // 18 IPv6 dst port
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: p, SkipTrue: 1},                   // 19 no match -> 21
		bpf.RetConstant{Val: accept},                                              // 20
		bpf.RetConstant{Val: 0},                                                   // 21
	}
}

// bpfProtoPort accepts packets of a specific proto with src/dst port == port.
func bpfProtoPort(proto string, port int, ipv4Only bool, accept uint32) []bpf.Instruction {
	p := uint32(port)
	pn := protoNum(proto)
	if ipv4Only {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: 12, Size: 2},                           // 0 ethertype
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x0800, SkipTrue: 10}, // 1 not IPv4 -> 12
			bpf.LoadAbsolute{Off: 23, Size: 1},                           // 2 IPv4 proto
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: pn, SkipTrue: 8},     // 3 wrong proto -> 12
			bpf.LoadAbsolute{Off: 20, Size: 2},                           // 4 flags+frag
			bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 6},  // 5 fragment -> 12
			bpf.LoadMemShift{Off: 14},                                    // 6 X = IHL*4
			bpf.LoadIndirect{Off: 14, Size: 2},                           // 7 src port
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 2},         // 8 match -> 11
			bpf.LoadIndirect{Off: 16, Size: 2},                           // 9 dst port
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: p, SkipTrue: 1},      // 10 no match -> 12
			bpf.RetConstant{Val: accept},                                 // 11
			bpf.RetConstant{Val: 0},                                      // 12
		}
	}
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                                        // 0 ethertype
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: 1},                 // 1 IPv4 -> 3
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86DD, SkipTrue: 9, SkipFalse: 16},  // 2 IPv6 -> 12, else -> 19
		bpf.LoadAbsolute{Off: 23, Size: 1},                                        // 3 IPv4 proto
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: pn, SkipTrue: 14},                 // 4 wrong proto -> 19
		bpf.LoadAbsolute{Off: 20, Size: 2},                                        // 5 flags+frag
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 12},              // 6 fragment -> 19
		bpf.LoadMemShift{Off: 14},                                                 // 7 X = IHL*4
		bpf.LoadIndirect{Off: 14, Size: 2},                                        // 8 src port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 8},                      // 9 match -> 18
		bpf.LoadIndirect{Off: 16, Size: 2},                                        // 10 dst port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 6, SkipFalse: 7},        // 11 match -> 18, else -> 19
		bpf.LoadAbsolute{Off: 20, Size: 1},                                        // 12 IPv6 next header
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: pn, SkipTrue: 5},                  // 13 wrong proto -> 19
		bpf.LoadAbsolute{Off: 54, Size: 2},                                        // 14 IPv6 src port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 2},                      // 15 match -> 18
		bpf.LoadAbsolute{Off: 56, Size: 2},                                        // 16 IPv6 dst port
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: p, SkipTrue: 1},                   // 17 no match -> 19
		bpf.RetConstant{Val: accept},                                              // 18
		bpf.RetConstant{Val: 0},                                                   // 19
	}
}
