package reporter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/loudmumble/lamprey/pkg/config"
)

func TestCSVFormulaNeutralizationAndMarkdownEscaping(t *testing.T) {
	rep := NewTrafficReporter(config.FormatCSV)
	report := &TrafficReport{
		Title: "Test",
		Sections: []*ReportSection{{
			Title: "Findings",
			Data: []map[string]interface{}{
				{"payload": "=CMD|' /C calc'!A0", "note": "a|b\nc"},
			},
		}},
	}
	csvOut := rep.Render(report)
	if strings.Contains(csvOut, ",=CMD") || strings.HasPrefix(csvOut, "=CMD") {
		t.Errorf("CSV formula was not neutralized: %s", csvOut)
	}
	if !strings.Contains(csvOut, "'=CMD") {
		t.Errorf("expected single-quote prefix on formula cell, got: %s", csvOut)
	}

	mdRep := NewTrafficReporter(config.FormatTable)
	mdOut := mdRep.Render(report)
	if !strings.Contains(mdOut, `a\|b c`) {
		t.Errorf("Markdown cell pipe/newline not escaped: %s", mdOut)
	}
}

func TestSARIFValidEmptyAndPopulatedAndHTMLCSP(t *testing.T) {
	sarifRep := NewTrafficReporter(config.FormatSARIF)
	emptyOut := sarifRep.Render(&TrafficReport{Title: "Empty"})
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(emptyOut), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	runs := doc["runs"].([]interface{})
	run0 := runs[0].(map[string]interface{})
	// results must be [] (not null)
	if _, ok := run0["results"].([]interface{}); !ok {
		t.Errorf("expected SARIF results to be JSON array, got %T (%v)", run0["results"], run0["results"])
	}

	// HTML report must include CSP and escape script tags
	htmlRep := NewTrafficReporter(config.FormatHTML)
	htmlOut := htmlRep.Render(&TrafficReport{
		Title: "<script>alert(1)</script>",
		Sections: []*ReportSection{{
			Title: "Data",
			Data:  []map[string]interface{}{{"k": "<img src=x onerror=alert(1)>"}},
		}},
	})
	if !strings.Contains(htmlOut, "Content-Security-Policy") {
		t.Error("HTML report missing CSP meta tag")
	}
	if strings.Contains(htmlOut, "<script>alert(1)</script>") || strings.Contains(htmlOut, "<img src=x") {
		t.Errorf("HTML report did not escape dynamic values: %s", htmlOut)
	}
}
