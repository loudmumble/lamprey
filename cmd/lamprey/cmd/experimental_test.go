package cmd

import (
	"fmt"
	"testing"

	"github.com/loudmumble/lamprey/pkg/flow"
)

// ML outliers are leads, not detections: they must never be reported above
// "low", so --fail-on medium/high and SIEM severities are not driven by them.
func TestMLAnomaliesSeverityCapped(t *testing.T) {
	var flows []*flow.Flow
	for i := 0; i < 200; i++ {
		flows = append(flows, &flow.Flow{Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000 + i, DstIP: "10.0.0.2", DstPort: 443,
			TxPackets: 10, RxPackets: 10, TxBytes: 1000, RxBytes: 5000, FirstSeen: 0, LastSeen: 1})
	}
	// A few extreme outliers.
	for i := 0; i < 3; i++ {
		flows = append(flows, &flow.Flow{Proto: "tcp", SrcIP: "10.0.0.9", SrcPort: 50000 + i, DstIP: "203.0.113.5", DstPort: 31337,
			TxPackets: 90000, RxPackets: 1, TxBytes: 900_000_000, RxBytes: 60, FirstSeen: 0, LastSeen: 3600})
	}
	items := collectMLAnomaliesFromFlows(flows, 10)
	if len(items) == 0 {
		t.Fatal("expected the outliers to be reported")
	}
	for _, it := range items {
		sev := fmt.Sprint(it.Summary()["severity"])
		if severityRank[sev] > severityRank["low"] {
			t.Fatalf("ML anomaly reported at %q; must be at most low", sev)
		}
	}
}

func TestMLAnomaliesSkipSmallCaptures(t *testing.T) {
	var flows []*flow.Flow
	for i := 0; i < minMLFlows-1; i++ {
		flows = append(flows, &flow.Flow{Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000 + i, DstIP: "10.0.0.2", DstPort: 80 + i%3})
	}
	if items := collectMLAnomaliesFromFlows(flows, 10); len(items) != 0 {
		t.Fatalf("expected no ML scoring below %d flows, got %d rows", minMLFlows, len(items))
	}
}

func TestExperimentalIntegrationFlagsHidden(t *testing.T) {
	for _, name := range []string{"dw-url", "dw-token", "dw-ca", "marshald-url"} {
		f := rootCmd.PersistentFlags().Lookup(name)
		if f == nil {
			t.Fatalf("flag --%s missing; existing users rely on it", name)
		}
		if !f.Hidden {
			t.Fatalf("flag --%s should be hidden from --help while experimental", name)
		}
	}
}
