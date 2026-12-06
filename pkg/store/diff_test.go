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

func TestDiffSessionsRemovedFields(t *testing.T) {
	base := Record{
		Source: "a.pcap",
		Payload: map[string]interface{}{
			"open_ports": []interface{}{"10.0.0.1:22", "10.0.0.1:80"},
			"ja3":        []interface{}{"oldja3"},
			"ja4":        []interface{}{"oldja4"},
		},
	}
	curr := Record{
		Source: "b.pcap",
		Payload: map[string]interface{}{
			"open_ports": []interface{}{"10.0.0.1:80"},
			"ja3":        []interface{}{},
			"ja4":        []interface{}{},
		},
	}
	d := DiffSessions(base, curr)
	if len(d.RemovedPorts) != 1 || d.RemovedPorts[0] != "10.0.0.1:22" {
		t.Errorf("expected RemovedPorts=[10.0.0.1:22], got %v", d.RemovedPorts)
	}
	if len(d.RemovedJA3) != 1 || d.RemovedJA3[0] != "oldja3" {
		t.Errorf("expected RemovedJA3=[oldja3], got %v", d.RemovedJA3)
	}
	if len(d.RemovedJA4) != 1 || d.RemovedJA4[0] != "oldja4" {
		t.Errorf("expected RemovedJA4=[oldja4], got %v", d.RemovedJA4)
	}
}
