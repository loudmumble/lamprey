package reassembly

import (
	"fmt"
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func makeTCPPkt(srcIP, dstIP string, sp, dp int, seq uint32, flags int, payload string) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		Timestamp: 1.0,
		IP:        &capture.IPHeader{Version: 4, SrcIP: srcIP, DstIP: dstIP, Protocol: capture.ProtoTCP},
		TCP:       &capture.TCPHeader{SrcPort: sp, DstPort: dp, SeqNum: seq, Flags: flags},
		Payload:   []byte(payload),
	}
}

func TestReassemblyPreBaseSegmentDoesNotDropStream(t *testing.T) {
	// Regression test for IDS evasion: a spoofed/retransmitted segment with
	// seq < base must NOT wrap uint32 subtraction to 4 GiB and drop valid data.
	r := New()
	r.AddPacket(makeTCPPkt("10.0.0.1", "10.0.0.2", 50000, 80, 1000, capture.TCPSyn, ""))
	// Malicious segment before base (base = 1001, seq = 1000 -> offset -1)
	r.AddPacket(makeTCPPkt("10.0.0.1", "10.0.0.2", 50000, 80, 1000, capture.TCPAck, "EVIL"))
	// Legitimate stream data
	r.AddPacket(makeTCPPkt("10.0.0.1", "10.0.0.2", 50000, 80, 1001, capture.TCPAck, "password="))
	r.AddPacket(makeTCPPkt("10.0.0.1", "10.0.0.2", 50000, 80, 1010, capture.TCPAck, "supersecret"))

	streams := r.Streams()
	if len(streams) != 1 {
		t.Fatalf("expected 1 stream, got %d", len(streams))
	}
	if string(streams[0].Data) != "password=supersecret" {
		t.Errorf("stream corrupted by pre-base segment: got %q", string(streams[0].Data))
	}
}

func TestReassemblySeqWraparound(t *testing.T) {
	r := New()
	r.AddPacket(makeTCPPkt("10.0.0.1", "10.0.0.2", 50000, 80, 0xFFFFFFFA, capture.TCPSyn, ""))
	// base = 0xFFFFFFFB; 5 bytes wrap right across 0xFFFFFFFF -> 0x00000000
	r.AddPacket(makeTCPPkt("10.0.0.1", "10.0.0.2", 50000, 80, 0x00000000, capture.TCPAck, "WORLD"))
	r.AddPacket(makeTCPPkt("10.0.0.1", "10.0.0.2", 50000, 80, 0xFFFFFFFB, capture.TCPAck, "HELLO"))

	streams := r.Streams()
	if len(streams) != 1 || string(streams[0].Data) != "HELLOWORLD" {
		t.Fatalf("expected HELLOWORLD across uint32 wrap, got %+v", streams)
	}
}

func TestReassemblyMaxStreamsBound(t *testing.T) {
	r := New()
	r.MaxStreams = 5
	for i := 0; i < 20; i++ {
		r.AddPacket(makeTCPPkt(fmt.Sprintf("10.0.0.%d", i+1), "10.0.0.254", 1000+i, 80, 1, capture.TCPAck, "x"))
	}
	if got := len(r.Streams()); got != 5 {
		t.Errorf("expected 5 bounded streams, got %d", got)
	}
}
