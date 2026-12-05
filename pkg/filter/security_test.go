package filter

import (
	"encoding/binary"
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func ethIPv6(nextHdr byte, srcPort, dstPort int) []byte {
	f := make([]byte, 14+40+4)
	binary.BigEndian.PutUint16(f[12:14], 0x86DD)
	f[14] = 0x60
	f[14+6] = nextHdr
	binary.BigEndian.PutUint16(f[54:56], uint16(srcPort))
	binary.BigEndian.PutUint16(f[56:58], uint16(dstPort))
	return f
}

func TestBPFIPv4OnlyAndIPv6Support(t *testing.T) {
	v4TCP443 := ethIPv4(6, 50000, 443)
	v6TCP443 := ethIPv6(6, 50000, 443)
	v6UDP53 := ethIPv6(17, 50000, 53)

	// "ip" must now compile and accept IPv4 only
	if n, ok := runBPF(t, "ip", v4TCP443); !ok || n == 0 {
		t.Fatalf("ip filter should accept IPv4 (n=%d ok=%v)", n, ok)
	}
	if n, _ := runBPF(t, "ip", v6TCP443); n != 0 {
		t.Errorf("ip filter should reject IPv6")
	}

	// "tcp", "port 443", "tcp and port 443" must accept BOTH IPv4 and IPv6
	for _, expr := range []string{"tcp", "port 443", "tcp and port 443"} {
		if n, ok := runBPF(t, expr, v6TCP443); !ok || n == 0 {
			t.Errorf("%q should accept IPv6 TCP/443 (n=%d ok=%v)", expr, n, ok)
		}
		if n, _ := runBPF(t, expr, v6UDP53); n != 0 {
			t.Errorf("%q should reject IPv6 UDP/53", expr)
		}
	}

	// Non-first IPv4 fragment must be rejected by port filters
	frag := ethIPv4(6, 50000, 443)
	binary.BigEndian.PutUint16(frag[20:22], 0x0001) // frag offset = 1
	if n, _ := runBPF(t, "port 443", frag); n != 0 {
		t.Errorf("port 443 should reject non-first IPv4 fragment")
	}
	if n, _ := runBPF(t, "tcp and port 443", frag); n != 0 {
		t.Errorf("tcp and port 443 should reject non-first IPv4 fragment")
	}

	// Conflicting terms must return ok=false (fallback to userspace)
	for _, expr := range []string{"tcp and udp", "port 80 and port 443"} {
		if _, ok := CompileBPF(expr); ok {
			t.Errorf("expected conflicting %q to return ok=false", expr)
		}
	}
}

func TestUserspaceFilterEdgeCases(t *testing.T) {
	for _, bad := range []string{"and", "or", "tcp or", "port 70000", "port -1"} {
		if _, err := Compile(bad); err == nil {
			t.Errorf("expected error for invalid filter %q", bad)
		}
	}

	// IPv6 canonicalization
	f, err := Compile("host 2001:0db8::0001")
	if err != nil {
		t.Fatalf("Compile IPv6 host: %v", err)
	}
	pkt := &capture.ParsedPacket{
		IP: &capture.IPHeader{Version: 6, SrcIP: "2001:db8::1", DstIP: "2001:db8::2"},
	}
	if !f.Match(pkt) {
		t.Error("expected canonicalized IPv6 host filter to match")
	}
}
