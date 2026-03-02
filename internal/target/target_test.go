package target

import (
	"testing"

	"github.com/loudmumble/lamprey/internal/capture"
)

func TestGuessOSLinux(t *testing.T) {
	os := GuessOS(64)
	if os != "Linux/Unix" {
		t.Errorf("expected Linux/Unix for TTL=64, got %s", os)
	}
}

func TestGuessOSWindows(t *testing.T) {
	os := GuessOS(128)
	if os != "Windows" {
		t.Errorf("expected Windows for TTL=128, got %s", os)
	}
}

func TestGuessOSSolaris(t *testing.T) {
	os := GuessOS(200)
	if os != "Solaris/AIX" {
		t.Errorf("expected Solaris/AIX for TTL=200, got %s", os)
	}
}

func TestGuessOSCustomLow(t *testing.T) {
	os := GuessOS(10)
	if os != "Unknown/Custom" {
		t.Errorf("expected Unknown/Custom for TTL=10, got %s", os)
	}
}

func TestServiceInfoUpdate(t *testing.T) {
	svc := &ServiceInfo{Port: 80, Protocol: "tcp", FirstSeen: 1000, LastSeen: 1000, PacketCount: 1}
	svc.Update(1500)
	if svc.PacketCount != 2 {
		t.Errorf("expected PacketCount=2, got %d", svc.PacketCount)
	}
	if svc.LastSeen != 1500 {
		t.Errorf("expected LastSeen=1500, got %f", svc.LastSeen)
	}
	if svc.FirstSeen != 1000 {
		t.Errorf("expected FirstSeen=1000 (unchanged), got %f", svc.FirstSeen)
	}
	// Update with earlier timestamp
	svc.Update(500)
	if svc.FirstSeen != 500 {
		t.Errorf("expected FirstSeen=500, got %f", svc.FirstSeen)
	}
}

func TestHostProfileAddService(t *testing.T) {
	hp := NewHostProfile("10.0.0.1")
	svc := hp.AddService(80, "tcp", "http", 1000.0)
	if svc.Port != 80 {
		t.Errorf("expected port=80, got %d", svc.Port)
	}
	if svc.ServiceName != "http" {
		t.Errorf("expected service_name=http, got %s", svc.ServiceName)
	}
	if len(hp.Services) != 1 {
		t.Errorf("expected 1 service, got %d", len(hp.Services))
	}
}

func TestHostProfileAddServiceUpdate(t *testing.T) {
	hp := NewHostProfile("10.0.0.1")
	hp.AddService(80, "tcp", "", 1000.0)
	svc := hp.AddService(80, "tcp", "http", 2000.0)
	if svc.ServiceName != "http" {
		t.Errorf("expected updated service_name=http, got %s", svc.ServiceName)
	}
	if svc.PacketCount != 2 {
		t.Errorf("expected PacketCount=2, got %d", svc.PacketCount)
	}
	if len(hp.Services) != 1 {
		t.Errorf("expected still 1 service, got %d", len(hp.Services))
	}
}

func TestHostProfileUpdateTiming(t *testing.T) {
	hp := NewHostProfile("10.0.0.1")
	hp.UpdateTiming(1000.0)
	hp.UpdateTiming(2000.0)
	hp.UpdateTiming(500.0)
	if hp.FirstSeen != 500.0 {
		t.Errorf("expected FirstSeen=500, got %f", hp.FirstSeen)
	}
	if hp.LastSeen != 2000.0 {
		t.Errorf("expected LastSeen=2000, got %f", hp.LastSeen)
	}
	if hp.TotalPackets != 3 {
		t.Errorf("expected TotalPackets=3, got %d", hp.TotalPackets)
	}
}

func TestHostProfileAddTTL(t *testing.T) {
	hp := NewHostProfile("10.0.0.1")
	hp.AddTTL(64)
	if len(hp.OSHints) != 1 || hp.OSHints[0] != "Linux/Unix" {
		t.Errorf("expected [Linux/Unix], got %v", hp.OSHints)
	}
	// Adding same TTL range again should not duplicate
	hp.AddTTL(60)
	if len(hp.OSHints) != 1 {
		t.Errorf("expected still 1 OS hint, got %v", hp.OSHints)
	}
	// Adding different TTL range should add
	hp.AddTTL(128)
	if len(hp.OSHints) != 2 {
		t.Errorf("expected 2 OS hints, got %v", hp.OSHints)
	}
}

func TestHostProfileSummary(t *testing.T) {
	hp := NewHostProfile("10.0.0.1")
	hp.AddService(80, "tcp", "http", 1000.0)
	hp.AddTTL(64)
	hp.UpdateTiming(1000.0)
	hp.Peers["192.168.1.1"] = true

	s := hp.Summary()
	if s["ip"] != "10.0.0.1" {
		t.Errorf("expected ip=10.0.0.1, got %v", s["ip"])
	}
	services := s["services"].([]map[string]interface{})
	if len(services) != 1 {
		t.Errorf("expected 1 service, got %d", len(services))
	}
	peers := s["peers"].([]string)
	if len(peers) != 1 || peers[0] != "192.168.1.1" {
		t.Errorf("expected peers=[192.168.1.1], got %v", peers)
	}
}

func makePacket(srcIP, dstIP string, srcPort, dstPort int, ts float64) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		Timestamp: ts,
		Ethernet:  &capture.EthernetFrame{DstMAC: "aa:bb:cc:dd:ee:ff", SrcMAC: "00:11:22:33:44:55"},
		IP:        &capture.IPHeader{SrcIP: srcIP, DstIP: dstIP, TTL: 64, Protocol: capture.ProtoTCP},
		TCP:       &capture.TCPHeader{SrcPort: srcPort, DstPort: dstPort, DataOffset: 5, Flags: capture.TCPPsh | capture.TCPAck},
	}
}

func TestTargetIdentifierProcess(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0)
	updated := ti.Process(pkt)
	if len(updated) != 2 {
		t.Fatalf("expected 2 updated hosts, got %d", len(updated))
	}
}

func TestTargetIdentifierGetHost(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0)
	ti.Process(pkt)
	host := ti.GetHost("192.168.1.10")
	if host == nil {
		t.Fatal("expected host profile for 192.168.1.10")
	}
	if host.IP != "192.168.1.10" {
		t.Errorf("expected IP=192.168.1.10, got %s", host.IP)
	}
}

func TestTargetIdentifierGetAllHosts(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0)
	ti.Process(pkt)
	hosts := ti.GetAllHosts()
	if len(hosts) != 2 {
		t.Errorf("expected 2 hosts, got %d", len(hosts))
	}
}

func TestTargetIdentifierProcessMany(t *testing.T) {
	ti := NewTargetIdentifier()
	packets := []*capture.ParsedPacket{
		makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0),
		makePacket("192.168.1.10", "10.0.0.2", 54322, 443, 1001.0),
	}
	result := ti.ProcessMany(packets)
	if len(result) != 3 { // 192.168.1.10, 10.0.0.1, 10.0.0.2
		t.Errorf("expected 3 hosts, got %d", len(result))
	}
}

func TestPeerTracking(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0)
	ti.Process(pkt)
	src := ti.GetHost("192.168.1.10")
	if !src.Peers["10.0.0.1"] {
		t.Error("expected 10.0.0.1 in peers of 192.168.1.10")
	}
	dst := ti.GetHost("10.0.0.1")
	if !dst.Peers["192.168.1.10"] {
		t.Error("expected 192.168.1.10 in peers of 10.0.0.1")
	}
}

func TestGetServicesByPort(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0)
	ti.Process(pkt)
	results := ti.GetServicesByPort(80)
	if len(results) == 0 {
		t.Error("expected services on port 80")
	}
}

func TestReset(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0)
	ti.Process(pkt)
	ti.Reset()
	hosts := ti.GetAllHosts()
	if len(hosts) != 0 {
		t.Errorf("expected 0 hosts after reset, got %d", len(hosts))
	}
}

func TestProcessPacketWithoutIP(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := &capture.ParsedPacket{Timestamp: 1000.0}
	updated := ti.Process(pkt)
	if len(updated) != 0 {
		t.Errorf("expected 0 updated hosts for packet without IP, got %d", len(updated))
	}
}

func TestMACAddressTracking(t *testing.T) {
	ti := NewTargetIdentifier()
	pkt := makePacket("192.168.1.10", "10.0.0.1", 54321, 80, 1000.0)
	ti.Process(pkt)
	src := ti.GetHost("192.168.1.10")
	if src.MACAddress != "00:11:22:33:44:55" {
		t.Errorf("expected SrcMAC, got %s", src.MACAddress)
	}
}
