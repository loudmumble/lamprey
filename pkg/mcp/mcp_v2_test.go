package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// writePcap writes frames into a temp classic pcap and returns the path.
// Reuses buildPcap/buildPacket-style helpers from mcp_test.go via raw bytes.
func writePcapV2(t *testing.T, frames [][]byte) string {
	t.Helper()
	gh := make([]byte, 24)
	// magic 0xA1B2C3D4 little-endian
	gh[0], gh[1], gh[2], gh[3] = 0xd4, 0xc3, 0xb2, 0xa1
	gh[4], gh[5] = 2, 0
	gh[6], gh[7] = 4, 0
	gh[16], gh[17], gh[18], gh[19] = 0xff, 0xff, 0, 0
	gh[20] = 1
	out := gh
	for i, f := range frames {
		rec := make([]byte, 16)
		rec[0] = byte(i)
		rec[8] = byte(len(f) & 0xff)
		rec[9] = byte((len(f) >> 8) & 0xff)
		rec[12] = byte(len(f) & 0xff)
		rec[13] = byte((len(f) >> 8) & 0xff)
		out = append(out, rec...)
		out = append(out, f...)
	}
	path := filepath.Join(t.TempDir(), "v2.pcap")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func ethIP4UDP(dport int, payload []byte) []byte {
	f := make([]byte, 14)
	f[12], f[13] = 0x08, 0x00
	ip := make([]byte, 20)
	ip[0] = 0x45
	totalLen := 20 + 8 + len(payload)
	ip[2], ip[3] = byte(totalLen>>8), byte(totalLen)
	ip[8] = 64
	ip[9] = 17 // UDP
	ip[12], ip[13], ip[14], ip[15] = 10, 0, 0, 5
	ip[16], ip[17], ip[18], ip[19] = 8, 8, 8, 8
	udp := make([]byte, 8)
	udp[2], udp[3] = byte(dport>>8), byte(dport)
	ulen := 8 + len(payload)
	udp[4], udp[5] = byte(ulen>>8), byte(ulen)
	return append(append(append(f, ip...), udp...), payload...)
}

func TestRunDNSTool(t *testing.T) {
	// DNS query for a tunneling-style domain over UDP/53.
	name := "k7x2m9q4z1p8w3r6t5y0n2v8b4h7j3l9aq2ws5ed8rf4tg.tunnel.example.com"
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range splitDots(name) {
		q = append(q, byte(len(label)))
		q = append(q, []byte(label)...)
	}
	q = append(q, 0x00, 0x00, 0x10, 0x00, 0x01) // TXT, IN

	path := writePcapV2(t, [][]byte{ethIP4UDP(53, q)})
	out, err := CallTool("lamprey_dns", map[string]interface{}{"pcap_file": path})
	if err != nil {
		t.Fatal(err)
	}
	var res map[string]interface{}
	json.Unmarshal([]byte(out), &res)
	if res["total"].(float64) < 1 {
		t.Errorf("expected DNS findings, got %v", res)
	}
}

func TestRunFlowsTool(t *testing.T) {
	path := writePcapV2(t, [][]byte{ethIP4UDP(53, []byte("hi")), ethIP4UDP(53, []byte("yo"))})
	out, err := CallTool("lamprey_flows", map[string]interface{}{"pcap_file": path})
	if err != nil {
		t.Fatal(err)
	}
	var res map[string]interface{}
	json.Unmarshal([]byte(out), &res)
	if res["status"] != "completed" {
		t.Errorf("unexpected status: %v", res)
	}
	if res["total"].(float64) < 1 {
		t.Errorf("expected at least one flow, got %v", res["total"])
	}
}

func TestRunToolsMissingFile(t *testing.T) {
	for _, tool := range []string{"lamprey_dns", "lamprey_tls", "lamprey_scan", "lamprey_flows"} {
		out, err := CallTool(tool, map[string]interface{}{})
		if err != nil {
			t.Fatalf("%s returned error: %v", tool, err)
		}
		var res map[string]interface{}
		json.Unmarshal([]byte(out), &res)
		if res["error"] == nil {
			t.Errorf("%s should report missing pcap_file", tool)
		}
	}
}

func splitDots(s string) []string {
	var out []string
	cur := ""
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(s[i])
		}
	}
	return append(out, cur)
}
