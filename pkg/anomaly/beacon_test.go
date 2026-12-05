package anomaly

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func TestBeaconDetectorPeriodicVsJittery(t *testing.T) {
	det := NewAnomalyDetector(2.0)

	// Periodic C2 beacon every 5.0s (+/- 0.05s) on port 443 -> must trigger TypeBeacon once
	beaconHits := 0
	ts := 1700000000.0
	for i := 0; i < 12; i++ {
		if i%2 == 0 {
			ts += 5.05
		} else {
			ts += 4.95
		}
		pkt := &capture.ParsedPacket{
			Timestamp: ts,
			IP:        &capture.IPHeader{Version: 4, SrcIP: "10.0.0.5", DstIP: "198.51.100.7", Protocol: capture.ProtoTCP},
			TCP:       &capture.TCPHeader{SrcPort: 50000 + i, DstPort: 443, Flags: capture.TCPSyn},
		}
		for _, a := range det.Analyze(pkt) {
			if a.AnomalyType == TypeBeacon {
				beaconHits++
			}
		}
	}
	if beaconHits != 1 {
		t.Errorf("expected exactly 1 C2 beacon alert, got %d", beaconHits)
	}

	// Highly irregular human browsing intervals must NOT trigger TypeBeacon
	det2 := NewAnomalyDetector(2.0)
	deltas := []float64{2, 45, 3, 120, 1.5, 60, 4, 90, 2, 180, 5}
	ts2 := 1700000000.0
	for i, d := range deltas {
		ts2 += d
		pkt := &capture.ParsedPacket{
			Timestamp: ts2,
			IP:        &capture.IPHeader{Version: 4, SrcIP: "10.0.0.9", DstIP: "93.184.216.34", Protocol: capture.ProtoTCP},
			TCP:       &capture.TCPHeader{SrcPort: 40000 + i, DstPort: 443, Flags: capture.TCPSyn},
		}
		for _, a := range det2.Analyze(pkt) {
			if a.AnomalyType == TypeBeacon {
				t.Errorf("irregular traffic falsely triggered beacon: %+v", a)
			}
		}
	}
}
