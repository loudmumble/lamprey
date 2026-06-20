package mcp

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
)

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

func writeTempPcap(t *testing.T, packets ...[]byte) string {
	t.Helper()
	pcapData := buildPcap(packets...)
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test.pcap")
	if err := os.WriteFile(path, pcapData, 0644); err != nil {
		t.Fatalf("write temp pcap: %v", err)
	}
	return path
}

func TestListTools(t *testing.T) {
	tools := ListTools()
	if len(tools) != 8 {
		t.Fatalf("expected 8 tools, got %d", len(tools))
	}
	names := make(map[string]bool)
	for _, tool := range tools {
		names[tool.Name] = true
	}
	expected := []string{
		"lamprey_analyze", "lamprey_credentials", "lamprey_hosts", "lamprey_report",
		"lamprey_dns", "lamprey_tls", "lamprey_scan", "lamprey_flows",
	}
	for _, name := range expected {
		if !names[name] {
			t.Errorf("missing tool: %s", name)
		}
	}
}

func TestCallToolUnknown(t *testing.T) {
	_, err := CallTool("nonexistent", nil)
	if err == nil {
		t.Error("expected error for unknown tool")
	}
}

func TestCallToolAnalyze(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("GET / HTTP/1.1\r\n"))
	path := writeTempPcap(t, pkt)

	result, err := CallTool("lamprey_analyze", map[string]interface{}{"pcap_file": path})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(result), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["status"] != "completed" {
		t.Errorf("expected status=completed, got %v", parsed["status"])
	}
	if parsed["packet_count"].(float64) != 1 {
		t.Errorf("expected packet_count=1, got %v", parsed["packet_count"])
	}
}

func TestCallToolAnalyzeMissingFile(t *testing.T) {
	result, err := CallTool("lamprey_analyze", map[string]interface{}{"pcap_file": ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(result), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if _, ok := parsed["error"]; !ok {
		t.Error("expected error field")
	}
}

func TestCallToolAnalyzeBadFile(t *testing.T) {
	result, err := CallTool("lamprey_analyze", map[string]interface{}{"pcap_file": "/nonexistent/path.pcap"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	json.Unmarshal([]byte(result), &parsed)
	if _, ok := parsed["error"]; !ok {
		t.Error("expected error for nonexistent file")
	}
}

func TestCallToolCredentials(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("password=supersecret123"))
	path := writeTempPcap(t, pkt)

	result, err := CallTool("lamprey_credentials", map[string]interface{}{"pcap_file": path})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	json.Unmarshal([]byte(result), &parsed)
	if parsed["status"] != "found" {
		t.Errorf("expected status=found, got %v", parsed["status"])
	}
}

func TestCallToolCredentialsClean(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("Hello World"))
	path := writeTempPcap(t, pkt)

	result, err := CallTool("lamprey_credentials", map[string]interface{}{"pcap_file": path})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	json.Unmarshal([]byte(result), &parsed)
	if parsed["status"] != "clean" {
		t.Errorf("expected status=clean, got %v", parsed["status"])
	}
}

func TestCallToolHosts(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("data"))
	path := writeTempPcap(t, pkt)

	result, err := CallTool("lamprey_hosts", map[string]interface{}{"pcap_file": path})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	json.Unmarshal([]byte(result), &parsed)
	if parsed["status"] != "completed" {
		t.Errorf("expected status=completed, got %v", parsed["status"])
	}
	total := parsed["total"].(float64)
	if total < 2 {
		t.Errorf("expected at least 2 hosts, got %v", total)
	}
}

func TestCallToolReport(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("GET / HTTP/1.1\r\n"))
	path := writeTempPcap(t, pkt)

	result, err := CallTool("lamprey_report", map[string]interface{}{"pcap_file": path, "format": "json"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(result), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
}

func TestCallToolCredentialsMissing(t *testing.T) {
	result, err := CallTool("lamprey_credentials", map[string]interface{}{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	json.Unmarshal([]byte(result), &parsed)
	if _, ok := parsed["error"]; !ok {
		t.Error("expected error for missing pcap_file")
	}
}

func TestCallToolHostsMissing(t *testing.T) {
	result, err := CallTool("lamprey_hosts", map[string]interface{}{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]interface{}
	json.Unmarshal([]byte(result), &parsed)
	if _, ok := parsed["error"]; !ok {
		t.Error("expected error for missing pcap_file")
	}
}

func TestToolDefFields(t *testing.T) {
	tools := ListTools()
	for _, tool := range tools {
		if tool.Name == "" {
			t.Error("tool name should not be empty")
		}
		if tool.Description == "" {
			t.Error("tool description should not be empty")
		}
	}
}
