package reassembly

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func seg(srcIP, dstIP string, srcPort, dstPort int, seq uint32, flags int, ts float64, payload string) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		Timestamp: ts,
		IP:        &capture.IPHeader{Version: 4, SrcIP: srcIP, DstIP: dstIP, Protocol: capture.ProtoTCP, TTL: 64},
		TCP:       &capture.TCPHeader{SrcPort: srcPort, DstPort: dstPort, SeqNum: seq, Flags: flags, DataOffset: 5},
		Payload:   []byte(payload),
	}
}

func TestInOrderReassembly(t *testing.T) {
	r := New()
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh|capture.TCPAck, 1.0, "GET / HT"))
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 108, capture.TCPPsh|capture.TCPAck, 1.1, "TP/1.1\r\n"))

	streams := r.Streams()
	if len(streams) != 1 {
		t.Fatalf("expected 1 stream, got %d", len(streams))
	}
	if got := string(streams[0].Data); got != "GET / HTTP/1.1\r\n" {
		t.Errorf("reassembled data wrong: %q", got)
	}
	if streams[0].HasGaps {
		t.Error("did not expect gaps")
	}
}

func TestOutOfOrderReassembly(t *testing.T) {
	r := New()
	// Second segment arrives first.
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 108, capture.TCPPsh, 1.1, "TP/1.1\r\n"))
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh, 1.0, "GET / HT"))

	streams := r.Streams()
	if len(streams) != 1 {
		t.Fatalf("expected 1 stream, got %d", len(streams))
	}
	if got := string(streams[0].Data); got != "GET / HTTP/1.1\r\n" {
		t.Errorf("out-of-order reassembly wrong: %q", got)
	}
}

func TestRetransmitDedup(t *testing.T) {
	r := New()
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh, 1.0, "HELLO"))
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh, 1.0, "HELLO")) // exact retransmit
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 105, capture.TCPPsh, 1.1, "WORLD"))

	streams := r.Streams()
	if got := string(streams[0].Data); got != "HELLOWORLD" {
		t.Errorf("dedup wrong: %q", got)
	}
}

func TestOverlapTrim(t *testing.T) {
	r := New()
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh, 1.0, "ABCDEF"))
	// Overlaps the last 3 bytes of the previous segment, then adds new data.
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 103, capture.TCPPsh, 1.1, "DEFGHI"))

	streams := r.Streams()
	if got := string(streams[0].Data); got != "ABCDEFGHI" {
		t.Errorf("overlap trim wrong: %q", got)
	}
}

func TestGapFlagged(t *testing.T) {
	r := New()
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh, 1.0, "AAAA"))
	// Skip seq 104-199; next segment at 200 leaves a gap.
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 200, capture.TCPPsh, 1.1, "BBBB"))

	streams := r.Streams()
	if !streams[0].HasGaps {
		t.Error("expected gap to be flagged")
	}
	if got := string(streams[0].Data); got != "AAAABBBB" {
		t.Errorf("expected best-effort concat across gap, got %q", got)
	}
}

func TestBidirectionalSeparated(t *testing.T) {
	r := New()
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh, 1.0, "request"))
	r.AddPacket(seg("2.2.2.2", "1.1.1.1", 80, 1000, 500, capture.TCPPsh, 1.1, "response"))

	streams := r.Streams()
	if len(streams) != 2 {
		t.Fatalf("expected 2 directional streams, got %d", len(streams))
	}
}

func TestISNRelativeBase(t *testing.T) {
	r := New()
	// SYN consumes one sequence number; data starts at ISN+1.
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 1000, capture.TCPSyn, 1.0, ""))
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 1001, capture.TCPPsh, 1.1, "payload"))

	streams := r.Streams()
	if len(streams) != 1 {
		t.Fatalf("expected 1 stream, got %d", len(streams))
	}
	if got := string(streams[0].Data); got != "payload" {
		t.Errorf("ISN-relative base wrong: %q", got)
	}
}

func TestMaxStreamBytesBound(t *testing.T) {
	r := New()
	r.MaxStreamBytes = 4
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 100, capture.TCPPsh, 1.0, "ABCD"))
	r.AddPacket(seg("1.1.1.1", "2.2.2.2", 1000, 80, 104, capture.TCPPsh, 1.1, "EFGH")) // dropped: over limit
	streams := r.Streams()
	if got := string(streams[0].Data); got != "ABCD" {
		t.Errorf("expected bound to drop excess, got %q", got)
	}
}

func TestNonTCPIgnored(t *testing.T) {
	r := New()
	r.AddPacket(&capture.ParsedPacket{IP: &capture.IPHeader{Version: 4, Protocol: capture.ProtoUDP}})
	if len(r.Streams()) != 0 {
		t.Error("UDP packet should be ignored by TCP reassembler")
	}
}
