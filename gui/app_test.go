package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func buildSyntheticPcap(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	w := capture.NewPcapWriter(&buf)

	eth := make([]byte, 14)
	copy(eth[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(eth[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	binary.BigEndian.PutUint16(eth[12:14], capture.EthertypeIPv4)

	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n")
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(payload)))
	ip[8] = 64
	ip[9] = capture.ProtoTCP
	copy(ip[12:16], net.IPv4(192, 168, 1, 10).To4())
	copy(ip[16:20], net.IPv4(10, 0, 0, 1).To4())

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 54321)
	binary.BigEndian.PutUint16(tcp[2:4], 80)
	tcp[12] = 0x50
	tcp[13] = capture.TCPAck | capture.TCPPsh

	pkt := append(append(append(eth, ip...), tcp...), payload...)
	if err := w.WritePacket(1700000000.0, pkt); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "test.pcap")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAnalyzePCAP(t *testing.T) {
	app := NewApp()
	app.startup(context.Background())

	pcapPath := buildSyntheticPcap(t)
	report, err := app.AnalyzePCAP(pcapPath)
	if err != nil {
		t.Fatalf("AnalyzePCAP failed: %v", err)
	}
	if report == nil {
		t.Fatal("Report is nil")
	}
	if packetCount, ok := report["packet_count"].(int); !ok || packetCount != 1 {
		t.Errorf("expected packet_count=1, got %v (%T)", report["packet_count"], report["packet_count"])
	}
	if _, exists := report["sections"]; !exists {
		t.Error("Sections missing from report")
	}

	// StopSniffing must be idempotent and race-free even when not running
	app.StopSniffing()
	app.StopSniffing()
}
