package store

import "testing"

func TestDiffSessions(t *testing.T) {
	base := Record{
		Source: "day1.pcap",
		Payload: map[string]interface{}{
			"packets":    100,
			"findings":   1,
			"hosts":      []interface{}{"10.0.0.1", "10.0.0.2"},
			"open_ports": []interface{}{"10.0.0.2:80"},
			"ja3":        []interface{}{"aaa111"},
		},
	}
	curr := Record{
		Source: "day2.pcap",
		Payload: map[string]interface{}{
			"packets":    150,
			"findings":   3,
			"hosts":      []interface{}{"10.0.0.1", "10.0.0.3"},
			"open_ports": []interface{}{"10.0.0.2:80", "10.0.0.3:4444"},
			"ja3":        []interface{}{"aaa111", "bbb222"},
		},
	}
	d := DiffSessions(base, curr)
	if len(d.NewHosts) != 1 || d.NewHosts[0] != "10.0.0.3" {
		t.Errorf("unexpected NewHosts: %v", d.NewHosts)
	}
	if len(d.RemovedHosts) != 1 || d.RemovedHosts[0] != "10.0.0.2" {
		t.Errorf("unexpected RemovedHosts: %v", d.RemovedHosts)
	}
	if len(d.NewPorts) != 1 || d.NewPorts[0] != "10.0.0.3:4444" {
		t.Errorf("unexpected NewPorts: %v", d.NewPorts)
	}
	if len(d.NewJA3) != 1 || d.NewJA3[0] != "bbb222" {
		t.Errorf("unexpected NewJA3: %v", d.NewJA3)
	}
	if d.PacketDelta != 50 || d.FindingDelta != 2 {
		t.Errorf("unexpected deltas: packets=%d findings=%d", d.PacketDelta, d.FindingDelta)
	}
}
