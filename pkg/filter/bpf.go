package filter

import (
	"strconv"
	"strings"

	"golang.org/x/net/bpf"
)

// CompileBPF compiles a useful subset of the filter language to a classic BPF
// program (for in-kernel filtering via SO_ATTACH_FILTER on an Ethernet/IPv4
// socket). Supported shapes: "tcp", "udp", "ip", "port N", and
// "<tcp|udp> and port N". Anything else returns ok=false so the caller falls
// back to the userspace matcher.
func CompileBPF(expr string) ([]bpf.RawInstruction, bool) {
	toks := strings.Fields(strings.ToLower(strings.TrimSpace(expr)))
	proto := "" // "tcp" | "udp" | ""
	port := -1

	for i := 0; i < len(toks); i++ {
		switch toks[i] {
		case "and":
			continue
		case "tcp":
			proto = "tcp"
		case "udp":
			proto = "udp"
		case "ip":
			// no-op; IPv4 gate is always emitted
		case "port":
			if i+1 >= len(toks) {
				return nil, false
			}
			p, err := strconv.Atoi(toks[i+1])
			if err != nil || p < 0 || p > 65535 {
				return nil, false
			}
			port = p
			i++
		default:
			return nil, false // unsupported term
		}
	}
	if proto == "" && port < 0 {
		return nil, false
	}

	const accept = 262144 // snaplen
	var ins []bpf.Instruction
	switch {
	case proto != "" && port >= 0:
		ins = bpfProtoPort(proto, port, accept)
	case proto != "":
		ins = bpfProtoOnly(proto, accept)
	default: // port only (tcp or udp)
		ins = bpfPortAny(port, accept)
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

// bpfProtoOnly accepts IPv4 packets of the given transport protocol.
func bpfProtoOnly(proto string, accept uint32) []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                                    // ethertype
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x0800, SkipTrue: 3},          // not IPv4 -> reject
		bpf.LoadAbsolute{Off: 23, Size: 1},                                    // IP protocol
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: protoNum(proto), SkipTrue: 1}, // wrong proto -> reject
		bpf.RetConstant{Val: accept},
		bpf.RetConstant{Val: 0},
	}
}

// bpfPortAny accepts IPv4 TCP/UDP packets where src or dst port == port.
func bpfPortAny(port int, accept uint32) []bpf.Instruction {
	p := uint32(port)
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                           // 0 ethertype
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x0800, SkipTrue: 9}, // 1 not IPv4 -> reject(11)
		bpf.LoadAbsolute{Off: 23, Size: 1},                           // 2 IP proto
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 1},         // 3 tcp -> ports(5)
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 17, SkipTrue: 6},     // 4 not udp -> reject(11)
		bpf.LoadMemShift{Off: 14},                                    // 5 X = IP header length
		bpf.LoadIndirect{Off: 14, Size: 2},                           // 6 src port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 2},         // 7 match -> accept(10)
		bpf.LoadIndirect{Off: 16, Size: 2},                           // 8 dst port
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: p, SkipTrue: 1},      // 9 no match -> reject(11)
		bpf.RetConstant{Val: accept},                                 // 10
		bpf.RetConstant{Val: 0},                                      // 11
	}
}

// bpfProtoPort accepts IPv4 packets of a specific proto with src/dst port == port.
func bpfProtoPort(proto string, port int, accept uint32) []bpf.Instruction {
	p := uint32(port)
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                                    // 0 ethertype
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x0800, SkipTrue: 8},          // 1 not IPv4 -> reject(10)
		bpf.LoadAbsolute{Off: 23, Size: 1},                                    // 2 IP proto
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: protoNum(proto), SkipTrue: 6}, // 3 wrong proto -> reject(10)
		bpf.LoadMemShift{Off: 14},                                             // 4 X = IP header length
		bpf.LoadIndirect{Off: 14, Size: 2},                                    // 5 src port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 2},                  // 6 match -> accept(9)
		bpf.LoadIndirect{Off: 16, Size: 2},                                    // 7 dst port
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: p, SkipTrue: 1},               // 8 no match -> reject(10)
		bpf.RetConstant{Val: accept},                                          // 9
		bpf.RetConstant{Val: 0},                                               // 10
	}
}
