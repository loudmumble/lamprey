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
	r.KeepEvicted = true
	for i := 0; i < 20; i++ {
		r.AddPacket(makeTCPPkt(fmt.Sprintf("10.0.0.%d", i+1), "10.0.0.254", 1000+i, 80, 1, capture.TCPAck, "x"))
	}
	// At most MaxStreams live half-streams plus MaxStreams evicted-but-not-yet-
	// flushed streams are retained; everything beyond that is dropped and counted.
	if got := r.Len(); got != 5 {
		t.Errorf("expected 5 live streams, got %d", got)
	}
	if got := len(r.Streams()); got != 10 {
		t.Errorf("expected 10 retained streams (5 live + 5 evicted), got %d", got)
	}
	if got := r.Dropped(); got != 10 {
		t.Errorf("expected 10 dropped streams, got %d", got)
	}
}

// Evicted streams must be handed to the next flush instead of silently lost,
// so a caller that flushes regularly never loses data to the stream cap.
func TestReassemblyEvictedStreamsAreFlushed(t *testing.T) {
	r := New()
	r.MaxStreams = 2
	r.KeepEvicted = true
	var got []*ReassembledStream
	for i := 0; i < 6; i++ {
		r.AddPacket(makeTCPPkt(fmt.Sprintf("10.0.1.%d", i+1), "10.0.0.254", 2000+i, 80, 1, capture.TCPAck, "data"))
		got = append(got, r.FlushIdle(1e9, 1e12)...) // drains pending only
	}
	got = append(got, r.FlushAll()...)
	if len(got) != 6 {
		t.Fatalf("expected all 6 streams to be delivered, got %d", len(got))
	}
	if r.Dropped() != 0 {
		t.Fatalf("expected no drops when flushing regularly, got %d", r.Dropped())
	}
}

func TestReassemblyFlushIdleKeepsRecentAndClosedStreams(t *testing.T) {
	r := New()
	old := makeTCPPkt("10.0.2.1", "10.0.0.254", 3000, 80, 1, capture.TCPAck, "old")
	old.Timestamp = 100
	recent := makeTCPPkt("10.0.2.2", "10.0.0.254", 3001, 80, 1, capture.TCPAck|capture.TCPFin, "new")
	recent.Timestamp = 290
	r.AddPacket(old)
	r.AddPacket(recent)
	flushed := r.FlushIdle(300, 120)
	if len(flushed) != 1 || string(flushed[0].Data) != "old" {
		t.Fatalf("expected only the idle stream to flush, got %+v", flushed)
	}
	if r.Len() != 1 {
		t.Fatalf("recently closed stream should stay buffered, have %d", r.Len())
	}
}

// Without KeepEvicted the reassembler keeps its old behaviour (evicted data is
// discarded, nothing extra is retained) but now counts what it dropped.
func TestReassemblyEvictionWithoutKeepIsCountedNotRetained(t *testing.T) {
	r := New()
	r.MaxStreams = 3
	for i := 0; i < 10; i++ {
		r.AddPacket(makeTCPPkt(fmt.Sprintf("10.0.3.%d", i+1), "10.0.0.254", 4000+i, 80, 1, capture.TCPAck, "x"))
	}
	if got := len(r.Streams()); got != 3 {
		t.Fatalf("expected only 3 live streams retained, got %d", got)
	}
	if got := r.Dropped(); got != 7 {
		t.Fatalf("expected 7 dropped streams, got %d", got)
	}
}
