package anomaly

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func TestVolumeSpikeAndServerReplySuppression(t *testing.T) {
	det := NewAnomalyDetector(2.0)

	// Feed 10 small baseline packets then a large 4096-byte volume spike
	for i := 0; i < 10; i++ {
		pkt := &capture.ParsedPacket{
			Timestamp: float64(i),
			IP:        &capture.IPHeader{Version: 4, SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Protocol: capture.ProtoTCP},
			TCP:       &capture.TCPHeader{SrcPort: 50000, DstPort: 80},
			RawData:   make([]byte, 100+(i%3)),
			Payload:   make([]byte, 40),
		}
		det.Analyze(pkt)
	}
	spike := &capture.ParsedPacket{
		Timestamp: 11,
		IP:        &capture.IPHeader{Version: 4, SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Protocol: capture.ProtoTCP},
		TCP:       &capture.TCPHeader{SrcPort: 50000, DstPort: 80},
		RawData:   make([]byte, 4096),
		Payload:   make([]byte, 4000),
	}
	foundSpike := false
	for _, a := range det.Analyze(spike) {
		if a.AnomalyType == TypeVolumeSpike {
			foundSpike = true
		}
	}
	if !foundSpike {
		t.Error("expected TypeVolumeSpike anomaly on 4096-byte burst")
	}

	// Server replying from port 443 to 30 different ephemeral client ports must NOT trigger port_scan or unusual_port
	det2 := NewAnomalyDetector(2.0)
	for p := 40000; p < 40030; p++ {
		reply := &capture.ParsedPacket{
			Timestamp: float64(p),
			IP:        &capture.IPHeader{Version: 4, SrcIP: "10.0.0.2", DstIP: "10.0.0.1", Protocol: capture.ProtoTCP},
			TCP:       &capture.TCPHeader{SrcPort: 443, DstPort: p, Flags: capture.TCPAck},
		}
		for _, a := range det2.Analyze(reply) {
			if a.AnomalyType == TypePortScan || a.AnomalyType == TypeUnusualPort {
				t.Errorf("server reply falsely triggered %s", a.AnomalyType)
			}
		}
	}
}
