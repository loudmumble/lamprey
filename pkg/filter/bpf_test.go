package filter

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

// ethIPv4 builds a minimal Ethernet+IPv4(+L4 ports) frame for VM testing.
func ethIPv4(proto byte, srcPort, dstPort int) []byte {
	f := make([]byte, 14+20+4)
	binary.BigEndian.PutUint16(f[12:14], 0x0800) // IPv4
	f[14] = 0x45                                 // version 4, IHL 5 (20 bytes)
	f[14+9] = proto                              // IP protocol at offset 23
	binary.BigEndian.PutUint16(f[34:36], uint16(srcPort))
	binary.BigEndian.PutUint16(f[36:38], uint16(dstPort))
	return f
}

func runBPF(t *testing.T, expr string, frame []byte) (int, bool) {
	t.Helper()
	raw, ok := CompileBPF(expr)
	if !ok {
		return 0, false
	}
	insns := make([]bpf.Instruction, 0, len(raw))
	// Convert raw back to instructions for the VM via Disassemble.
	dis, _ := bpf.Disassemble(raw)
	insns = append(insns, dis...)
	vm, err := bpf.NewVM(insns)
	if err != nil {
		t.Fatalf("vm: %v", err)
	}
	n, err := vm.Run(frame)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return n, true
}

func TestBPFProtoOnly(t *testing.T) {
	tcp := ethIPv4(6, 1234, 80)
	udp := ethIPv4(17, 1234, 53)

	if n, ok := runBPF(t, "tcp", tcp); !ok || n == 0 {
		t.Errorf("tcp filter should accept tcp packet (n=%d ok=%v)", n, ok)
	}
	if n, _ := runBPF(t, "tcp", udp); n != 0 {
		t.Errorf("tcp filter should reject udp packet (n=%d)", n)
	}
	if n, _ := runBPF(t, "udp", udp); n == 0 {
		t.Error("udp filter should accept udp packet")
	}
}

func TestBPFPortAny(t *testing.T) {
	tcp80 := ethIPv4(6, 50000, 80)
	tcp443 := ethIPv4(6, 50000, 443)
	udp53src := ethIPv4(17, 53, 40000)

	if n, _ := runBPF(t, "port 80", tcp80); n == 0 {
		t.Error("port 80 should accept dst-port-80 packet")
	}
	if n, _ := runBPF(t, "port 80", tcp443); n != 0 {
		t.Error("port 80 should reject port-443 packet")
	}
	if n, _ := runBPF(t, "port 53", udp53src); n == 0 {
		t.Error("port 53 should accept src-port-53 udp packet")
	}
}

func TestBPFProtoPort(t *testing.T) {
	tcp443 := ethIPv4(6, 50000, 443)
	udp443 := ethIPv4(17, 50000, 443)

	if n, _ := runBPF(t, "tcp and port 443", tcp443); n == 0 {
		t.Error("tcp and port 443 should accept tcp/443")
	}
	if n, _ := runBPF(t, "tcp and port 443", udp443); n != 0 {
		t.Error("tcp and port 443 should reject udp/443")
	}
}

func TestBPFUnsupported(t *testing.T) {
	for _, expr := range []string{"", "host 1.2.3.4", "ip6", "not tcp", "tcp or udp"} {
		if _, ok := CompileBPF(expr); ok {
			t.Errorf("expected %q to be unsupported by the BPF compiler", expr)
		}
	}
}
