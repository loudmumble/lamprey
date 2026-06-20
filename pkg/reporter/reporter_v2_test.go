package reporter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/loudmumble/lamprey/pkg/config"
)

type item struct{ m map[string]interface{} }

func (i item) Summary() map[string]interface{} { return i.m }

func sampleReport() *TrafficReport {
	r := NewTrafficReporter(config.FormatSARIF)
	return r.BuildReport(BuildReportOpts{
		Dissections: []map[string]interface{}{{"protocol": "http"}},
		Signatures: []SummaryItem{item{map[string]interface{}{
			"signature": "Log4Shell JNDI", "severity": "critical", "src_ip": "10.0.0.5",
		}}},
		PacketCount: 1,
	})
}

func TestRenderSARIF(t *testing.T) {
	r := NewTrafficReporter(config.FormatSARIF)
	out := r.Render(sampleReport())
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("SARIF not valid JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("SARIF version wrong: %v", doc["version"])
	}
	runs, ok := doc["runs"].([]interface{})
	if !ok || len(runs) != 1 {
		t.Fatalf("SARIF runs wrong: %v", doc["runs"])
	}
	results := runs[0].(map[string]interface{})["results"].([]interface{})
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	res := results[0].(map[string]interface{})
	if res["level"] != "error" {
		t.Errorf("critical should map to SARIF error, got %v", res["level"])
	}
}

func TestRenderHTML(t *testing.T) {
	r := NewTrafficReporter(config.FormatHTML)
	out := r.Render(sampleReport())
	if !strings.HasPrefix(out, "<!DOCTYPE html>") {
		t.Error("HTML missing doctype")
	}
	if !strings.Contains(out, "Log4Shell JNDI") {
		t.Error("HTML missing finding")
	}
	if !strings.Contains(out, "<table>") {
		t.Error("HTML missing table")
	}
}

func TestHTMLEscaping(t *testing.T) {
	r := NewTrafficReporter(config.FormatHTML)
	rep := r.BuildReport(BuildReportOpts{
		Signatures: []SummaryItem{item{map[string]interface{}{"signature": "<script>x</script>", "severity": "low"}}},
		PacketCount: 1,
	})
	out := r.Render(rep)
	if strings.Contains(out, "<script>x</script>") {
		t.Error("HTML did not escape user content")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Error("expected escaped script tag")
	}
}
