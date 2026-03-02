package dissector

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/loudmumble/lamprey/internal/capture"
)

func buildPacketWithPayload(srcPort, dstPort int, payload []byte) *capture.ParsedPacket {
	// Build a full parsed packet for dissector testing
	pkt := &capture.ParsedPacket{
		Timestamp: 1000.0,
		Ethernet:  &capture.EthernetFrame{DstMAC: "aa:bb:cc:dd:ee:ff", SrcMAC: "00:11:22:33:44:55", Ethertype: capture.EthertypeIPv4},
		IP:        &capture.IPHeader{Version: 4, IHL: 5, TTL: 64, Protocol: capture.ProtoTCP, SrcIP: "192.168.1.10", DstIP: "10.0.0.1"},
		TCP:       &capture.TCPHeader{SrcPort: srcPort, DstPort: dstPort, DataOffset: 5, Flags: capture.TCPPsh | capture.TCPAck},
		Payload:   payload,
	}
	return pkt
}

func buildRawPacket(srcPort, dstPort int, payload []byte) []byte {
	eth := make([]byte, 14)
	copy(eth[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(eth[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	eth[12], eth[13] = 0x08, 0x00

	ipPayloadLen := 20 + len(payload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+ipPayloadLen))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP("192.168.1.10").To4())
	copy(ip[16:20], net.ParseIP("10.0.0.1").To4())

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(dstPort))
	tcp[12] = 0x50
	tcp[13] = 0x18

	pkt := append(eth, ip...)
	pkt = append(pkt, tcp...)
	pkt = append(pkt, payload...)
	return pkt
}

func buildPcap(packets ...[]byte) []byte {
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xA1B2C3D4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], 1)

	var result []byte
	result = append(result, header...)
	for i, pkt := range packets {
		pktHeader := make([]byte, 16)
		binary.LittleEndian.PutUint32(pktHeader[0:4], uint32(1000+i))
		binary.LittleEndian.PutUint32(pktHeader[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(pktHeader[12:16], uint32(len(pkt)))
		result = append(result, pktHeader...)
		result = append(result, pkt...)
	}
	return result
}

func TestHTTPRequestSignature(t *testing.T) {
	pkt := buildPacketWithPayload(54321, 80, []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n"))
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoHTTP {
		t.Errorf("expected http, got %s", result.Protocol)
	}
	if result.Method != "signature" {
		t.Errorf("expected signature method, got %s", result.Method)
	}
	if result.Confidence < 0.9 {
		t.Errorf("expected high confidence, got %f", result.Confidence)
	}
	if result.Metadata["http_method"] != "GET" {
		t.Errorf("expected http_method=GET, got %v", result.Metadata["http_method"])
	}
}

func TestHTTPResponseSignature(t *testing.T) {
	pkt := buildPacketWithPayload(80, 54321, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"))
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoHTTP {
		t.Errorf("expected http, got %s", result.Protocol)
	}
	if result.Metadata["http_direction"] != "response" {
		t.Errorf("expected response direction, got %v", result.Metadata["http_direction"])
	}
}

func TestSSHBannerSignature(t *testing.T) {
	pkt := buildPacketWithPayload(22, 54321, []byte("SSH-2.0-OpenSSH_8.9\r\n"))
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoSSH {
		t.Errorf("expected ssh, got %s", result.Protocol)
	}
	if result.Confidence < 0.95 {
		t.Errorf("expected very high confidence, got %f", result.Confidence)
	}
	if result.Metadata["ssh_banner"] != "SSH-2.0-OpenSSH_8.9" {
		t.Errorf("unexpected ssh_banner: %v", result.Metadata["ssh_banner"])
	}
}

func TestFTPBannerSignature(t *testing.T) {
	pkt := buildPacketWithPayload(21, 54321, []byte("220 FTP Server Ready\r\n"))
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoFTP {
		t.Errorf("expected ftp, got %s", result.Protocol)
	}
}

func TestRedisSignature(t *testing.T) {
	pkt := buildPacketWithPayload(54321, 6379, []byte("*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"))
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoRedis {
		t.Errorf("expected redis, got %s", result.Protocol)
	}
}

func TestPortOnlyDetection(t *testing.T) {
	pkt := buildPacketWithPayload(54321, 443, []byte{0x16, 0x03, 0x01}) // TLS hello, not matching any signature
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoHTTPS {
		t.Errorf("expected https via port, got %s", result.Protocol)
	}
	if result.Method != "port" {
		t.Errorf("expected port method, got %s", result.Method)
	}
}

func TestUnknownProtocol(t *testing.T) {
	pkt := buildPacketWithPayload(55555, 55556, []byte("random binary data"))
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoUnknown {
		t.Errorf("expected unknown, got %s", result.Protocol)
	}
	if result.Confidence != 0.0 {
		t.Errorf("expected 0 confidence, got %f", result.Confidence)
	}
}

func TestPreferSignatureOverPort(t *testing.T) {
	// HTTP signature on port 443 should detect HTTP when preferring signature
	pkt := buildPacketWithPayload(54321, 443, []byte("GET / HTTP/1.1\r\n"))
	pd := NewProtocolDissector(true) // prefer signature
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoHTTP {
		t.Errorf("expected http (signature preferred), got %s", result.Protocol)
	}
}

func TestPreferPortOverSignature(t *testing.T) {
	pkt := buildPacketWithPayload(54321, 443, []byte("GET / HTTP/1.1\r\n"))
	pd := NewProtocolDissector(false) // prefer port
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoHTTPS {
		t.Errorf("expected https (port preferred), got %s", result.Protocol)
	}
}

func TestDissectMany(t *testing.T) {
	packets := []*capture.ParsedPacket{
		buildPacketWithPayload(54321, 80, []byte("GET / HTTP/1.1\r\n")),
		buildPacketWithPayload(22, 54321, []byte("SSH-2.0-OpenSSH_8.9\r\n")),
	}
	pd := NewProtocolDissector(true)
	results := pd.DissectMany(packets)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Protocol != ProtoHTTP {
		t.Errorf("first should be http, got %s", results[0].Protocol)
	}
	if results[1].Protocol != ProtoSSH {
		t.Errorf("second should be ssh, got %s", results[1].Protocol)
	}
}

func TestGetStats(t *testing.T) {
	pd := NewProtocolDissector(true)
	pd.Dissect(buildPacketWithPayload(54321, 80, []byte("GET / HTTP/1.1\r\n")))
	pd.Dissect(buildPacketWithPayload(54321, 80, []byte("POST /api HTTP/1.1\r\n")))
	pd.Dissect(buildPacketWithPayload(22, 54321, []byte("SSH-2.0-OpenSSH\r\n")))
	stats := pd.GetStats()
	if stats["http"] != 2 {
		t.Errorf("expected http=2, got %d", stats["http"])
	}
	if stats["ssh"] != 1 {
		t.Errorf("expected ssh=1, got %d", stats["ssh"])
	}
}

func TestResetStats(t *testing.T) {
	pd := NewProtocolDissector(true)
	pd.Dissect(buildPacketWithPayload(54321, 80, []byte("GET / HTTP/1.1\r\n")))
	pd.ResetStats()
	stats := pd.GetStats()
	if len(stats) != 0 {
		t.Errorf("expected empty stats after reset, got %v", stats)
	}
}

func TestIsCleartextHTTP(t *testing.T) {
	result := &DissectionResult{Protocol: ProtoHTTP}
	if !result.IsCleartext() {
		t.Error("HTTP should be cleartext")
	}
}

func TestIsCleartextHTTPS(t *testing.T) {
	result := &DissectionResult{Protocol: ProtoHTTPS}
	if result.IsCleartext() {
		t.Error("HTTPS should NOT be cleartext")
	}
}

func TestIsCleartextSSH(t *testing.T) {
	result := &DissectionResult{Protocol: ProtoSSH}
	if result.IsCleartext() {
		t.Error("SSH should NOT be cleartext")
	}
}

func TestDissectionResultSummary(t *testing.T) {
	result := &DissectionResult{
		Protocol:   ProtoHTTP,
		Confidence: 0.95,
		Method:     "signature",
		Metadata:   map[string]interface{}{"http_method": "GET"},
	}
	summary := result.Summary()
	if summary["protocol"] != "http" {
		t.Errorf("expected protocol=http, got %v", summary["protocol"])
	}
	if summary["cleartext"] != true {
		t.Errorf("expected cleartext=true, got %v", summary["cleartext"])
	}
	if summary["http_method"] != "GET" {
		t.Errorf("expected http_method=GET, got %v", summary["http_method"])
	}
}

func TestSMTPSignature(t *testing.T) {
	pkt := buildPacketWithPayload(25, 54321, []byte("EHLO example.com\r\n"))
	pd := NewProtocolDissector(true)
	result := pd.Dissect(pkt)
	if result.Protocol != ProtoSMTP {
		t.Errorf("expected smtp, got %s", result.Protocol)
	}
}
