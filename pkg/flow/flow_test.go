package flow

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func pkt(src, dst string, sp, dp int, ts float64, raw int, flags int) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		Timestamp: ts,
		RawData:   make([]byte, raw),
		IP:        &capture.IPHeader{Version: 4, SrcIP: src, DstIP: dst, Protocol: capture.ProtoTCP},
		TCP:       &capture.TCPHeader{SrcPort: sp, DstPort: dp, Flags: flags, DataOffset: 5},
	}
}

func TestBidirectionalAccounting(t *testing.T) {
	tr := NewTracker()
	tr.Add(pkt("1.1.1.1", "2.2.2.2", 5000, 80, 1.0, 100, capture.TCPSyn))
	tr.Add(pkt("2.2.2.2", "1.1.1.1", 80, 5000, 1.5, 200, capture.TCPSyn|capture.TCPAck))
	tr.Add(pkt("1.1.1.1", "2.2.2.2", 5000, 80, 2.0, 60, capture.TCPAck))

	flows := tr.Flows()
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	f := flows[0]
	if f.SrcIP != "1.1.1.1" || f.SrcPort != 5000 {
		t.Errorf("initiator wrong: %+v", f)
	}
	if f.TxPackets != 2 || f.RxPackets != 1 {
		t.Errorf("packet counts wrong: tx=%d rx=%d", f.TxPackets, f.RxPackets)
	}
	if f.TxBytes != 160 || f.RxBytes != 200 {
		t.Errorf("byte counts wrong: tx=%d rx=%d", f.TxBytes, f.RxBytes)
	}
	if f.Duration() != 1.0 {
		t.Errorf("duration wrong: %f", f.Duration())
	}
	if !f.Flags["SYN"] || !f.Flags["ACK"] {
		t.Errorf("flags not aggregated: %v", f.Flags)
	}
}

func TestSeparateFlows(t *testing.T) {
	tr := NewTracker()
	tr.Add(pkt("1.1.1.1", "2.2.2.2", 5000, 80, 1.0, 100, 0))
	tr.Add(pkt("1.1.1.1", "3.3.3.3", 5001, 443, 1.0, 100, 0))
	if len(tr.Flows()) != 2 {
		t.Errorf("expected 2 distinct flows, got %d", len(tr.Flows()))
	}
}
