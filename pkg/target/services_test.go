package target

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func tcpPkt(src, dst string, sp, dp int, flags int) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		Timestamp: 1000,
		IP:        &capture.IPHeader{SrcIP: src, DstIP: dst, TTL: 64, Protocol: capture.ProtoTCP},
		TCP:       &capture.TCPHeader{SrcPort: sp, DstPort: dp, DataOffset: 5, Flags: flags},
	}
}

// Unanswered SYNs (a port scan against closed ports) must not mark ports open,
// and the scanner's source port must not be reported as a service.
func TestServicesIgnoreUnansweredSYNAndClientPorts(t *testing.T) {
	ti := NewTargetIdentifier()
	for p := 1; p <= 30; p++ {
		ti.Process(tcpPkt("10.0.0.77", "10.0.0.80", 50000, p, capture.TCPSyn))
	}
	if n := len(ti.GetHost("10.0.0.80").Services); n != 0 {
		t.Fatalf("scan target should have 0 open ports, got %d", n)
	}
	if n := len(ti.GetHost("10.0.0.77").Services); n != 0 {
		t.Fatalf("scanner source port must not be a service, got %d", n)
	}
}

// A SYN-ACK proves the responder listens; the client's ephemeral port is not a service.
func TestServicesFromHandshakeAndEstablishedTraffic(t *testing.T) {
	ti := NewTargetIdentifier()
	ti.Process(tcpPkt("10.0.0.5", "10.0.0.80", 40001, 443, capture.TCPSyn))
	ti.Process(tcpPkt("10.0.0.80", "10.0.0.5", 443, 40001, capture.TCPSyn|capture.TCPAck))
	ti.Process(tcpPkt("10.0.0.5", "10.0.0.80", 40001, 443, capture.TCPAck|capture.TCPPsh))
	srv := ti.GetHost("10.0.0.80")
	if _, ok := srv.Services[443]; !ok || len(srv.Services) != 1 {
		t.Fatalf("expected only 443 on server, got %v", srv.Services)
	}
	if n := len(ti.GetHost("10.0.0.5").Services); n != 0 {
		t.Fatalf("client ephemeral port must not be a service, got %d", n)
	}
	// RST from a closed port is not an open service.
	ti.Process(tcpPkt("10.0.0.80", "10.0.0.5", 23, 40002, capture.TCPRst|capture.TCPAck))
	if _, ok := ti.GetHost("10.0.0.80").Services[23]; ok {
		t.Fatal("RST must not mark port 23 open")
	}
}

func TestServicesUDPResponder(t *testing.T) {
	ti := NewTargetIdentifier()
	q := &capture.ParsedPacket{IP: &capture.IPHeader{SrcIP: "10.0.0.5", DstIP: "10.0.0.53", TTL: 64}, UDP: &capture.UDPHeader{SrcPort: 53000, DstPort: 53}}
	r := &capture.ParsedPacket{IP: &capture.IPHeader{SrcIP: "10.0.0.53", DstIP: "10.0.0.5", TTL: 64}, UDP: &capture.UDPHeader{SrcPort: 53, DstPort: 53000}}
	ti.Process(q)
	if len(ti.GetHost("10.0.0.53").Services) != 0 {
		t.Fatal("an unanswered UDP datagram must not mark the port open")
	}
	ti.Process(r)
	if _, ok := ti.GetHost("10.0.0.53").Services[53]; !ok {
		t.Fatal("UDP responder on 53 should be a service")
	}
	if len(ti.GetHost("10.0.0.5").Services) != 0 {
		t.Fatal("UDP client port must not be a service")
	}
}

func TestGetAllHostsDeterministicOrder(t *testing.T) {
	ti := NewTargetIdentifier()
	ti.Process(tcpPkt("10.0.0.10", "10.0.0.9", 40000, 80, capture.TCPAck))
	ti.Process(tcpPkt("192.168.1.1", "10.0.0.2", 40000, 80, capture.TCPAck))
	hosts := ti.GetAllHosts()
	want := []string{"10.0.0.2", "10.0.0.9", "10.0.0.10", "192.168.1.1"}
	for i, h := range hosts {
		if h.IP != want[i] {
			t.Fatalf("order[%d]=%s want %s", i, h.IP, want[i])
		}
	}
}

// NULL, FIN and Xmas probes carry no ACK and prove nothing about the
// destination; the probe's source must not become a service either.
func TestServicesIgnoreNonACKProbes(t *testing.T) {
	ti := NewTargetIdentifier()
	for i, fl := range []int{0, capture.TCPFin, capture.TCPFin | capture.TCPPsh | capture.TCPUrg} {
		ti.Process(tcpPkt("10.0.0.77", "10.0.0.81", 50000+i, 22+i, fl))
		ti.Process(tcpPkt("10.0.0.77", "10.0.0.81", 443, 8000+i, fl))
	}
	if h := ti.GetHost("10.0.0.81"); h != nil && len(h.Services) != 0 {
		t.Fatalf("probe target should have 0 services, got %d", len(h.Services))
	}
	if h := ti.GetHost("10.0.0.77"); h != nil && len(h.Services) != 0 {
		t.Fatalf("probe source should have 0 services, got %d", len(h.Services))
	}
}
