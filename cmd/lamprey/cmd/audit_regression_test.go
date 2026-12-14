package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/loudmumble/lamprey/pkg/reporter"
)

func TestSplitEndpoint(t *testing.T) {
	cases := map[string][2]string{
		"10.0.0.5:40002":   {"10.0.0.5", "40002"},
		"[fd00::5]:40021":  {"fd00::5", "40021"},
		"10.0.0.5":         {"10.0.0.5", ""},
		"fd00::80":         {"fd00::80", ""},
		"":                 {"", ""},
		"example.com:8080": {"example.com:8080", ""},
	}
	for in, want := range cases {
		h, p := splitEndpoint(in)
		if h != want[0] || p != want[1] {
			t.Errorf("splitEndpoint(%q) = %q,%q want %q,%q", in, h, p, want[0], want[1])
		}
	}
}

// Every finding-bearing section must carry a severity so --fail-on, alert
// severities, and SARIF levels see DNS threats and anomalies.
func TestFailOnSeesDNSAndAnomalyFindings(t *testing.T) {
	rep := reporter.NewTrafficReporter("json")
	report := rep.BuildReport(reporter.BuildReportOpts{
		DNSThreats: []reporter.SummaryItem{fakeItem{"type": "dns_tunneling", "severity": "high"}},
		Anomalies:  []reporter.SummaryItem{fakeItem{"type": "arp_spoof", "severity": "high"}},
	})
	if n := countAtOrAbove(report, severityRank["high"]); n != 2 {
		t.Fatalf("countAtOrAbove(high) = %d, want 2", n)
	}
	events := alertsFromReport(report)
	for _, ev := range events {
		if ev.Severity != "high" {
			t.Errorf("alert %s severity = %s, want high", ev.Name, ev.Severity)
		}
	}
}

type fakeItem map[string]interface{}

func (f fakeItem) Summary() map[string]interface{} { return f }

func TestMCPPingAndRulesResourceHex(t *testing.T) {
	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"lamprey://rules/default"}}`,
	}
	var out bytes.Buffer
	if err := runMCPStdio(strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %s", len(lines), out.String())
	}
	var ping map[string]interface{}
	_ = json.Unmarshal([]byte(lines[0]), &ping)
	if ping["error"] != nil || ping["result"] == nil {
		t.Fatalf("ping should succeed: %s", lines[0])
	}
	var res struct {
		Result struct {
			Contents []struct{ Text string } `json:"contents"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &res); err != nil || len(res.Result.Contents) == 0 {
		t.Fatalf("bad resources/read: %s", lines[1])
	}
	var body struct {
		Signatures []struct {
			Name       string `json:"name"`
			PatternHex string `json:"pattern_hex"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal([]byte(res.Result.Contents[0].Text), &body); err != nil {
		t.Fatal(err)
	}
	for _, s := range body.Signatures {
		if s.PatternHex == "" {
			t.Errorf("signature %q has empty pattern_hex", s.Name)
		}
	}
}
