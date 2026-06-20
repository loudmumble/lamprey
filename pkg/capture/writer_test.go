package capture

import (
	"bytes"
	"testing"
)

func TestPcapWriterRoundTrip(t *testing.T) {
	frame := append(ethHdr(EthertypeIPv4), ipv4Hdr(ProtoUDP, "10.0.0.1", "10.0.0.2", 8)...)
	frame = append(frame, udpHdr(1234, 53, 0)...)

	var buf bytes.Buffer
	w := NewPcapWriter(&buf)
	if err := w.WritePacket(1700000000.5, frame); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(1700000001.25, frame); err != nil {
		t.Fatal(err)
	}

	pc := NewPacketCapture()
	pkts, err := pc.LoadPcapBytes(buf.Bytes())
	if err != nil {
		t.Fatalf("reload written pcap: %v", err)
	}
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(pkts))
	}
	if pkts[0].UDP == nil || pkts[0].UDP.DstPort != 53 {
		t.Errorf("round-trip parse wrong: %+v", pkts[0].UDP)
	}
	if pkts[0].Timestamp != 1700000000.5 {
		t.Errorf("timestamp round-trip wrong: %f", pkts[0].Timestamp)
	}
}
