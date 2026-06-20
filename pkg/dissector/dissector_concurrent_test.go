package dissector

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func makeHTTPPacket(dport int) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		IP:      &capture.IPHeader{Version: 4, SrcIP: "1.1.1.1", DstIP: "2.2.2.2", Protocol: capture.ProtoTCP},
		TCP:     &capture.TCPHeader{SrcPort: 40000, DstPort: dport, DataOffset: 5},
		Payload: []byte("GET / HTTP/1.1\r\n"),
	}
}

func TestConcurrentMatchesSerial(t *testing.T) {
	var packets []*capture.ParsedPacket
	for i := 0; i < 2000; i++ {
		packets = append(packets, makeHTTPPacket(80+i%3))
	}

	serial := NewProtocolDissector(true).DissectMany(packets)
	concurrent := NewProtocolDissector(true).DissectManyConcurrent(packets, 8)

	if len(serial) != len(concurrent) {
		t.Fatalf("length mismatch: %d vs %d", len(serial), len(concurrent))
	}
	for i := range serial {
		if serial[i].Protocol != concurrent[i].Protocol {
			t.Fatalf("result %d differs: %s vs %s", i, serial[i].Protocol, concurrent[i].Protocol)
		}
	}
}

func TestConcurrentStatsConsistent(t *testing.T) {
	var packets []*capture.ParsedPacket
	for i := 0; i < 1000; i++ {
		packets = append(packets, makeHTTPPacket(80))
	}
	pd := NewProtocolDissector(true)
	pd.DissectManyConcurrent(packets, 8)
	stats := pd.GetStats()
	total := 0
	for _, v := range stats {
		total += v
	}
	if total != 1000 {
		t.Errorf("stats total wrong under concurrency: %d", total)
	}
}
