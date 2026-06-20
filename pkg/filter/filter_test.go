package filter

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func tcp(src, dst string, sp, dp int) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		IP:  &capture.IPHeader{Version: 4, SrcIP: src, DstIP: dst, Protocol: capture.ProtoTCP},
		TCP: &capture.TCPHeader{SrcPort: sp, DstPort: dp},
	}
}
func udp(src, dst string, sp, dp int) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		IP:  &capture.IPHeader{Version: 4, SrcIP: src, DstIP: dst, Protocol: capture.ProtoUDP},
		UDP: &capture.UDPHeader{SrcPort: sp, DstPort: dp},
	}
}

func TestEmptyMatchesAll(t *testing.T) {
	f, _ := Compile("")
	if !f.Match(tcp("1.1.1.1", "2.2.2.2", 1, 2)) {
		t.Error("empty filter should match all")
	}
}

func TestProtoFilter(t *testing.T) {
	f, _ := Compile("tcp")
	if !f.Match(tcp("1.1.1.1", "2.2.2.2", 1, 80)) {
		t.Error("tcp filter should match tcp")
	}
	if f.Match(udp("1.1.1.1", "2.2.2.2", 1, 53)) {
		t.Error("tcp filter should not match udp")
	}
}

func TestPortFilter(t *testing.T) {
	f, _ := Compile("port 443")
	if !f.Match(tcp("1.1.1.1", "2.2.2.2", 50000, 443)) {
		t.Error("should match dst port 443")
	}
	if f.Match(tcp("1.1.1.1", "2.2.2.2", 50000, 80)) {
		t.Error("should not match port 80")
	}
}

func TestSrcDstFilters(t *testing.T) {
	f, _ := Compile("src host 1.1.1.1 and dst port 80")
	if !f.Match(tcp("1.1.1.1", "2.2.2.2", 5, 80)) {
		t.Error("should match src host + dst port")
	}
	if f.Match(tcp("9.9.9.9", "2.2.2.2", 5, 80)) {
		t.Error("wrong src host should not match")
	}
}

func TestAndOrNot(t *testing.T) {
	f, _ := Compile("tcp and port 80 or udp and port 53")
	if !f.Match(tcp("1.1.1.1", "2.2.2.2", 1, 80)) {
		t.Error("tcp/80 branch should match")
	}
	if !f.Match(udp("1.1.1.1", "2.2.2.2", 1, 53)) {
		t.Error("udp/53 branch should match")
	}
	if f.Match(tcp("1.1.1.1", "2.2.2.2", 1, 22)) {
		t.Error("tcp/22 should not match")
	}

	nf, _ := Compile("tcp and not host 10.0.0.1")
	if nf.Match(tcp("10.0.0.1", "2.2.2.2", 1, 80)) {
		t.Error("not host should exclude 10.0.0.1")
	}
	if !nf.Match(tcp("3.3.3.3", "2.2.2.2", 1, 80)) {
		t.Error("not host should allow others")
	}
}

func TestCompileErrors(t *testing.T) {
	for _, expr := range []string{"port", "host", "bogus", "src foo 1"} {
		if _, err := Compile(expr); err == nil {
			t.Errorf("expected error for %q", expr)
		}
	}
}
