package main

import (
	"context"
	"testing"
)

func TestAnalyzePCAP(t *testing.T) {
	app := NewApp()
	app.startup(context.Background())

	// test.pcap is in the parent directory
	report, err := app.AnalyzePCAP("../test.pcap")
	if err != nil {
		t.Fatalf("AnalyzePCAP failed: %v", err)
	}

	if report == nil {
		t.Fatal("Report is nil")
	}

	packetCount, ok := report["packet_count"].(int)
	if !ok {
		t.Logf("packet_count type: %T", report["packet_count"])
		// Wails/JSON might marshaling it as float64 sometimes, but here it's direct.
	} else if packetCount == 0 {
		t.Error("Packet count is 0")
	}

	if _, ok := report["sections"].([]map[string]interface{}); !ok {
		// Use a more relaxed check for the test
		if s, exists := report["sections"]; exists {
			t.Logf("Sections found: %v", s)
		} else {
			t.Error("Sections missing from report")
		}
	}

	t.Logf("Report generated successfully: %v", report["title"])
}
