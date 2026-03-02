package reporter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/loudmumble/lamprey/internal/config"
)

func TestReportSectionAdd(t *testing.T) {
	s := NewReportSection("Test Section")
	s.Add(map[string]interface{}{"key": "value"})
	s.Add(map[string]interface{}{"key2": "value2"})
	if s.Count() != 2 {
		t.Errorf("expected Count=2, got %d", s.Count())
	}
}

func TestReportSectionEmptyCount(t *testing.T) {
	s := NewReportSection("Empty")
	if s.Count() != 0 {
		t.Errorf("expected Count=0, got %d", s.Count())
	}
}

func TestTrafficReportToDict(t *testing.T) {
	r := NewTrafficReport(100, 5.5)
	section := NewReportSection("Protocol Analysis")
	section.Add(map[string]interface{}{"protocol": "http", "count": 50})
	r.AddSection(section)

	d := r.ToDict()
	if d["packet_count"] != 100 {
		t.Errorf("expected packet_count=100, got %v", d["packet_count"])
	}
	if d["duration_seconds"] != 5.5 {
		t.Errorf("expected duration_seconds=5.5, got %v", d["duration_seconds"])
	}
	sections := d["sections"].([]map[string]interface{})
	if len(sections) != 1 {
		t.Errorf("expected 1 section, got %d", len(sections))
	}
}

func TestTrafficReportAddSection(t *testing.T) {
	r := NewTrafficReport(10, 1.0)
	r.AddSection(NewReportSection("A"))
	r.AddSection(NewReportSection("B"))
	if len(r.Sections) != 2 {
		t.Errorf("expected 2 sections, got %d", len(r.Sections))
	}
}

// summaryItem implements SummaryItem for testing
type summaryItem struct {
	data map[string]interface{}
}

func (s *summaryItem) Summary() map[string]interface{} {
	return s.data
}

func TestBuildReportEmpty(t *testing.T) {
	rep := NewTrafficReporter(config.FormatJSON)
	report := rep.BuildReport(BuildReportOpts{PacketCount: 0, Duration: 0})
	if report.PacketCount != 0 {
		t.Errorf("expected PacketCount=0, got %d", report.PacketCount)
	}
	if len(report.Sections) != 0 {
		t.Errorf("expected 0 sections, got %d", len(report.Sections))
	}
}

func TestBuildReportWithDissections(t *testing.T) {
	rep := NewTrafficReporter(config.FormatJSON)
	dissections := []map[string]interface{}{
		{"protocol": "http", "confidence": 0.95},
		{"protocol": "http", "confidence": 0.90},
		{"protocol": "ssh", "confidence": 0.99},
	}
	report := rep.BuildReport(BuildReportOpts{
		Dissections: dissections,
		PacketCount: 3,
		Duration:    1.0,
	})
	if len(report.Sections) != 1 {
		t.Fatalf("expected 1 section, got %d", len(report.Sections))
	}
	if report.Sections[0].Title != "Protocol Analysis" {
		t.Errorf("expected Protocol Analysis, got %s", report.Sections[0].Title)
	}
}

func TestBuildReportWithCredentials(t *testing.T) {
	rep := NewTrafficReporter(config.FormatJSON)
	creds := []SummaryItem{
		&summaryItem{data: map[string]interface{}{"type": "password", "severity": "critical"}},
	}
	report := rep.BuildReport(BuildReportOpts{
		Credentials: creds,
		PacketCount: 1,
	})
	found := false
	for _, s := range report.Sections {
		if s.Title == "Credential Detections" {
			found = true
		}
	}
	if !found {
		t.Error("expected Credential Detections section")
	}
}

func TestRenderJSON(t *testing.T) {
	rep := NewTrafficReporter(config.FormatJSON)
	report := NewTrafficReport(10, 2.0)
	output := rep.Render(report)
	// Should be valid JSON
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(output), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if parsed["packet_count"].(float64) != 10 {
		t.Errorf("expected packet_count=10, got %v", parsed["packet_count"])
	}
}

func TestRenderMarkdown(t *testing.T) {
	rep := NewTrafficReporter(config.FormatTable)
	report := NewTrafficReport(10, 2.0)
	section := NewReportSection("Test")
	section.Add(map[string]interface{}{"protocol": "http"})
	report.AddSection(section)
	output := rep.Render(report)
	if !strings.Contains(output, "# Lamprey Traffic Analysis Report") {
		t.Error("expected Markdown heading")
	}
	if !strings.Contains(output, "**Packets**: 10") {
		t.Error("expected packet count in Markdown")
	}
	if !strings.Contains(output, "## Test") {
		t.Error("expected section heading")
	}
}

func TestRenderCSV(t *testing.T) {
	rep := NewTrafficReporter(config.FormatCSV)
	report := NewTrafficReport(5, 1.0)
	section := NewReportSection("Protocols")
	section.Add(map[string]interface{}{"protocol": "http", "count": 3})
	report.AddSection(section)
	output := rep.Render(report)
	if !strings.Contains(output, "# Protocols") {
		t.Error("expected section title in CSV")
	}
}

func TestRenderYAML(t *testing.T) {
	rep := NewTrafficReporter(config.FormatYAML)
	report := NewTrafficReport(10, 2.0)
	output := rep.Render(report)
	if !strings.Contains(output, "packet_count: 10") {
		t.Error("expected packet_count in YAML output")
	}
	if !strings.Contains(output, "duration_seconds: 2") {
		t.Error("expected duration_seconds in YAML output")
	}
}

func TestRenderDefaultFallback(t *testing.T) {
	rep := NewTrafficReporter(config.OutputFormat("invalid"))
	report := NewTrafficReport(10, 2.0)
	output := rep.Render(report)
	// Should fall back to JSON
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(output), &parsed); err != nil {
		t.Fatalf("expected JSON fallback, got: %s", output)
	}
}
