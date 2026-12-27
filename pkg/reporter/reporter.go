// Package reporter generates traffic analysis reports in JSON, Markdown,
// CSV, and YAML formats from analysis results across all Lamprey modules.
package reporter

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/lamprey/pkg/config"
	"gopkg.in/yaml.v3"
)

// ReportSection is a section within a traffic report.
type ReportSection struct {
	Title   string                   `json:"title"`
	Data    []map[string]interface{} `json:"data"`
	Summary string                   `json:"summary,omitempty"`
}

// NewReportSection creates a new section.
func NewReportSection(title string) *ReportSection {
	return &ReportSection{Title: title}
}

// Add adds a data item to this section.
func (s *ReportSection) Add(item map[string]interface{}) {
	s.Data = append(s.Data, item)
}

// Count returns the number of data items.
func (s *ReportSection) Count() int {
	return len(s.Data)
}

// TrafficReport is a complete traffic analysis report.
type TrafficReport struct {
	Title           string                 `json:"title"`
	GeneratedAt     string                 `json:"generated_at"`
	PacketCount     int                    `json:"packet_count"`
	DurationSeconds float64                `json:"duration_seconds"`
	Sections        []*ReportSection       `json:"sections"`
	Metadata        map[string]interface{} `json:"metadata,omitempty"`
}

// NewTrafficReport creates a new report.
func NewTrafficReport(packetCount int, duration float64) *TrafficReport {
	return &TrafficReport{
		Title:           "Lamprey Traffic Analysis Report",
		GeneratedAt:     time.Now().Format(time.RFC3339),
		PacketCount:     packetCount,
		DurationSeconds: duration,
		Metadata:        make(map[string]interface{}),
	}
}

// AddSection adds a section to the report.
func (r *TrafficReport) AddSection(section *ReportSection) {
	r.Sections = append(r.Sections, section)
}

// ToDict converts the full report to a map.
func (r *TrafficReport) ToDict() map[string]interface{} {
	sections := make([]map[string]interface{}, len(r.Sections))
	for i, s := range r.Sections {
		sections[i] = map[string]interface{}{
			"title":   s.Title,
			"count":   s.Count(),
			"summary": s.Summary,
			"data":    s.Data,
		}
	}
	return map[string]interface{}{
		"title":            r.Title,
		"generated_at":     r.GeneratedAt,
		"packet_count":     r.PacketCount,
		"duration_seconds": r.DurationSeconds,
		"metadata":         r.Metadata,
		"sections":         sections,
	}
}

// SummaryItem is a helper interface for items that can produce a summary map.
type SummaryItem interface {
	Summary() map[string]interface{}
}

// TrafficReporter generates traffic analysis reports from collected results.
type TrafficReporter struct {
	OutputFormat config.OutputFormat
}

// NewTrafficReporter creates a new reporter.
func NewTrafficReporter(format config.OutputFormat) *TrafficReporter {
	return &TrafficReporter{OutputFormat: format}
}

// BuildReportOpts contains options for building a report.
type BuildReportOpts struct {
	Dissections []map[string]interface{}
	// ProtocolCounts and DissectedPackets let streaming callers report the
	// protocol breakdown without retaining one summary per packet. They are
	// used only when Dissections is empty.
	ProtocolCounts   map[string]int
	DissectedPackets int
	Credentials      []SummaryItem
	Anomalies        []SummaryItem
	Hosts            []SummaryItem
	DNSThreats       []SummaryItem
	TLSInfo          []SummaryItem
	Signatures       []SummaryItem
	Flows            []SummaryItem
	IOCMatches       []SummaryItem
	Enrichment       []SummaryItem
	HTTPTxns         []SummaryItem
	TLSCerts         []SummaryItem
	Rollups          []SummaryItem
	MLAnomalies      []SummaryItem
	PacketCount      int
	Duration         float64
}

// BuildReport builds a comprehensive report from all analysis results.
func (r *TrafficReporter) BuildReport(opts BuildReportOpts) *TrafficReport {
	report := NewTrafficReport(opts.PacketCount, opts.Duration)

	protoCounts, dissected := opts.ProtocolCounts, opts.DissectedPackets
	if len(opts.Dissections) > 0 {
		protoCounts, dissected = make(map[string]int), len(opts.Dissections)
		for _, d := range opts.Dissections {
			if proto, ok := d["protocol"].(string); ok {
				protoCounts[proto]++
			}
		}
	}
	if dissected > 0 {
		section := NewReportSection("Protocol Analysis")
		// Deterministic order (most packets first, then name) so reports diff cleanly.
		protos := make([]string, 0, len(protoCounts))
		for proto := range protoCounts {
			protos = append(protos, proto)
		}
		sort.Slice(protos, func(i, j int) bool {
			if protoCounts[protos[i]] != protoCounts[protos[j]] {
				return protoCounts[protos[i]] > protoCounts[protos[j]]
			}
			return protos[i] < protos[j]
		})
		for _, proto := range protos {
			section.Add(map[string]interface{}{"protocol": proto, "count": protoCounts[proto]})
		}
		section.Summary = fmt.Sprintf("%d packets analyzed, %d protocols detected", dissected, len(protoCounts))
		report.AddSection(section)
	}

	if len(opts.Credentials) > 0 {
		section := NewReportSection("Credential Detections")
		for _, c := range opts.Credentials {
			section.Add(c.Summary())
		}
		section.Summary = fmt.Sprintf("%d credential(s) detected", len(opts.Credentials))
		report.AddSection(section)
	}

	if len(opts.Anomalies) > 0 {
		section := NewReportSection("Anomalies")
		for _, a := range opts.Anomalies {
			section.Add(a.Summary())
		}
		section.Summary = fmt.Sprintf("%d anomaly/anomalies detected", len(opts.Anomalies))
		report.AddSection(section)
	}

	if len(opts.DNSThreats) > 0 {
		section := NewReportSection("DNS Threats")
		for _, d := range opts.DNSThreats {
			section.Add(d.Summary())
		}
		section.Summary = fmt.Sprintf("%d suspicious DNS query/queries (tunneling/DGA)", len(opts.DNSThreats))
		report.AddSection(section)
	}

	if len(opts.TLSInfo) > 0 {
		section := NewReportSection("TLS Fingerprints")
		for _, t := range opts.TLSInfo {
			section.Add(t.Summary())
		}
		section.Summary = fmt.Sprintf("%d TLS handshake(s) fingerprinted", len(opts.TLSInfo))
		report.AddSection(section)
	}

	if len(opts.TLSCerts) > 0 {
		section := NewReportSection("TLS Certificates")
		for _, c := range opts.TLSCerts {
			section.Add(c.Summary())
		}
		section.Summary = fmt.Sprintf("%d certificate(s) inspected", len(opts.TLSCerts))
		report.AddSection(section)
	}

	if len(opts.HTTPTxns) > 0 {
		section := NewReportSection("HTTP Transactions")
		for _, h := range opts.HTTPTxns {
			section.Add(h.Summary())
		}
		section.Summary = fmt.Sprintf("%d HTTP message(s)", len(opts.HTTPTxns))
		report.AddSection(section)
	}

	if len(opts.Signatures) > 0 {
		section := NewReportSection("IDS Signature Matches")
		for _, s := range opts.Signatures {
			section.Add(s.Summary())
		}
		section.Summary = fmt.Sprintf("%d IDS signature match(es)", len(opts.Signatures))
		report.AddSection(section)
	}

	if len(opts.IOCMatches) > 0 {
		section := NewReportSection("IOC Matches")
		for _, m := range opts.IOCMatches {
			section.Add(m.Summary())
		}
		section.Summary = fmt.Sprintf("%d indicator-of-compromise match(es)", len(opts.IOCMatches))
		report.AddSection(section)
	}

	if len(opts.Flows) > 0 {
		section := NewReportSection("Flows")
		for _, f := range opts.Flows {
			section.Add(f.Summary())
		}
		section.Summary = fmt.Sprintf("%d bidirectional flow(s)", len(opts.Flows))
		report.AddSection(section)
	}

	if len(opts.Enrichment) > 0 {
		section := NewReportSection("Host Enrichment")
		for _, e := range opts.Enrichment {
			section.Add(e.Summary())
		}
		section.Summary = fmt.Sprintf("%d host(s) enriched (vendor/geo/OS)", len(opts.Enrichment))
		report.AddSection(section)
	}

	if len(opts.Hosts) > 0 {
		section := NewReportSection("Host Discovery")
		for _, h := range opts.Hosts {
			section.Add(h.Summary())
		}
		section.Summary = fmt.Sprintf("%d host(s) discovered", len(opts.Hosts))
		report.AddSection(section)
	}

	if len(opts.MLAnomalies) > 0 {
		section := NewReportSection("ML Anomalies")
		for _, m := range opts.MLAnomalies {
			section.Add(m.Summary())
		}
		section.Summary = fmt.Sprintf("%d flow(s) flagged by Isolation Forest", len(opts.MLAnomalies))
		report.AddSection(section)
	}

	if len(opts.Rollups) > 0 {
		section := NewReportSection("Top-N Summary")
		for _, r := range opts.Rollups {
			section.Add(r.Summary())
		}
		section.Summary = "top talkers, destination ports, and protocols"
		report.AddSection(section)
	}

	return report
}

// Render renders a report to the configured output format.
func (r *TrafficReporter) Render(report *TrafficReport) string {
	switch r.OutputFormat {
	case config.FormatJSON:
		return r.renderJSON(report)
	case config.FormatTable:
		return r.renderMarkdown(report)
	case config.FormatCSV:
		return r.renderCSV(report)
	case config.FormatYAML:
		return r.renderYAML(report)
	case config.FormatSARIF:
		return r.renderSARIF(report)
	case config.FormatHTML:
		return r.renderHTML(report)
	default:
		return r.renderJSON(report)
	}
}

func (r *TrafficReporter) renderJSON(report *TrafficReport) string {
	data, err := json.MarshalIndent(report.ToDict(), "", "  ")
	if err != nil {
		b, _ := json.Marshal(map[string]string{"error": err.Error()})
		return string(b)
	}
	return string(data)
}

func escapeMarkdownCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\r\n", " ", "\n", " ", "\r", " ").Replace(s)
}

func sanitizeCSVCell(s string) string {
	if len(s) == 0 {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func (r *TrafficReporter) renderMarkdown(report *TrafficReport) string {
	var lines []string
	lines = append(lines, fmt.Sprintf("# %s", report.Title), "")
	lines = append(lines, fmt.Sprintf("**Generated**: %s", report.GeneratedAt))
	lines = append(lines, fmt.Sprintf("**Packets**: %d", report.PacketCount))
	lines = append(lines, fmt.Sprintf("**Duration**: %.2fs", report.DurationSeconds))
	lines = append(lines, "")

	for _, section := range report.Sections {
		lines = append(lines, fmt.Sprintf("## %s", section.Title))
		if section.Summary != "" {
			lines = append(lines, fmt.Sprintf("*%s*", section.Summary))
		}
		lines = append(lines, "")

		if len(section.Data) > 0 {
			headers := make([]string, 0, len(section.Data[0]))
			for k := range section.Data[0] {
				headers = append(headers, k)
			}
			sort.Strings(headers)
			lines = append(lines, "| "+strings.Join(headers, " | ")+" |")
			dashes := make([]string, len(headers))
			for i := range dashes {
				dashes[i] = "---"
			}
			lines = append(lines, "| "+strings.Join(dashes, " | ")+" |")
			for _, row := range section.Data {
				vals := make([]string, len(headers))
				for i, h := range headers {
					vals[i] = escapeMarkdownCell(fmt.Sprintf("%v", row[h]))
				}
				lines = append(lines, "| "+strings.Join(vals, " | ")+" |")
			}
			lines = append(lines, "")
		}
	}

	return strings.Join(lines, "\n")
}

func (r *TrafficReporter) renderCSV(report *TrafficReport) string {
	var sb strings.Builder
	writer := csv.NewWriter(&sb)

	for _, section := range report.Sections {
		writer.Write([]string{fmt.Sprintf("# %s", section.Title)})
		if len(section.Data) > 0 {
			headers := make([]string, 0, len(section.Data[0]))
			for k := range section.Data[0] {
				headers = append(headers, k)
			}
			sort.Strings(headers)
			writer.Write(headers)
			for _, row := range section.Data {
				vals := make([]string, len(headers))
				for i, h := range headers {
					vals[i] = sanitizeCSVCell(fmt.Sprintf("%v", row[h]))
				}
				writer.Write(vals)
			}
		}
		writer.Write([]string{})
	}
	writer.Flush()
	return sb.String()
}

func (r *TrafficReporter) renderYAML(report *TrafficReport) string {
	data, err := yaml.Marshal(report.ToDict())
	if err != nil {
		return fmt.Sprintf("error: %q", err.Error())
	}
	return string(data)
}

// severityToSARIFLevel maps section/finding severities to SARIF levels.
func severityToSARIFLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func sarifRuleID(title string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(title), " ", "-"))
}

// renderSARIF emits a SARIF 2.1.0 log. Each finding-bearing section row becomes
// a result; this enables ingestion by code-scanning/CI tooling.
func (r *TrafficReporter) renderSARIF(report *TrafficReport) string {
	type sarifMessage struct {
		Text string `json:"text"`
	}
	type sarifArtifactLocation struct {
		URI string `json:"uri"`
	}
	type sarifPhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifMessage    `json:"message"`
		Locations []sarifLocation `json:"locations,omitempty"`
	}
	type sarifRule struct {
		ID               string       `json:"id"`
		Name             string       `json:"name"`
		ShortDescription sarifMessage `json:"shortDescription"`
	}

	results := make([]sarifResult, 0)
	rules := make([]sarifRule, 0)
	seenRules := make(map[string]bool)
	finding := map[string]bool{
		"Credential Detections": true, "Anomalies": true, "DNS Threats": true,
		"IDS Signature Matches": true, "IOC Matches": true,
		"TLS Certificates": true, "ML Anomalies": true,
	}
	for _, s := range report.Sections {
		if !finding[s.Title] {
			continue
		}
		ruleID := sarifRuleID(s.Title)
		for _, row := range s.Data {
			if !seenRules[ruleID] {
				seenRules[ruleID] = true
				rules = append(rules, sarifRule{
					ID:               ruleID,
					Name:             s.Title,
					ShortDescription: sarifMessage{Text: s.Title},
				})
			}
			sev, _ := row["severity"].(string)
			res := sarifResult{
				RuleID:  ruleID,
				Level:   severityToSARIFLevel(sev),
				Message: sarifMessage{Text: rowToText(s.Title, row)},
			}
			if src, ok := row["src_ip"].(string); ok && src != "" {
				res.Locations = []sarifLocation{{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: "network://" + src},
					},
				}}
			}
			results = append(results, res)
		}
	}
	doc := map[string]interface{}{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]interface{}{{
			"tool": map[string]interface{}{
				"driver": map[string]interface{}{
					"name":           "lamprey",
					"informationUri": "https://gitlab.com/loudmumble/lamprey",
					"rules":          rules,
				},
			},
			"results": results,
		}},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		b, _ := json.Marshal(map[string]string{"error": err.Error()})
		return string(b)
	}
	return string(data)
}

func rowToText(title string, row map[string]interface{}) string {
	parts := []string{title + ":"}
	keys := make([]string, 0, len(row))
	for k := range row {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, row[k]))
	}
	return strings.Join(parts, " ")
}

type htmlSectionView struct {
	Title   string
	Summary string
	Headers []string
	Rows    [][]string
}

type htmlReportView struct {
	Title           string
	GeneratedAt     string
	PacketCount     int
	DurationSeconds string
	Sections        []htmlSectionView
}

var htmlReportTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';"><title>{{.Title}}</title><style>body{font-family:system-ui,sans-serif;margin:2rem;background:#0b0e14;color:#d7dce5}h1{color:#7aa2f7}h2{color:#9ece6a;border-bottom:1px solid #2a2f3a;padding-bottom:.2rem}table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}th,td{border:1px solid #2a2f3a;padding:.35rem .6rem;text-align:left;font-size:.9rem}th{background:#161b24}.muted{color:#8b94a6}</style></head><body><h1>{{.Title}}</h1><p class="muted">Generated {{.GeneratedAt}} &middot; {{.PacketCount}} packets &middot; {{.DurationSeconds}}s</p>{{range .Sections}}<h2>{{.Title}}</h2>{{if .Summary}}<p class="muted">{{.Summary}}</p>{{end}}{{if .Headers}}<table><tr>{{range .Headers}}<th>{{.}}</th>{{end}}</tr>{{range .Rows}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>{{end}}</table>{{end}}{{end}}</body></html>`))

// renderHTML emits a self-contained HTML report using html/template with CSP.
func (r *TrafficReporter) renderHTML(report *TrafficReport) string {
	view := htmlReportView{
		Title:           report.Title,
		GeneratedAt:     report.GeneratedAt,
		PacketCount:     report.PacketCount,
		DurationSeconds: fmt.Sprintf("%.2f", report.DurationSeconds),
	}
	for _, s := range report.Sections {
		sv := htmlSectionView{Title: s.Title, Summary: s.Summary}
		if len(s.Data) > 0 {
			headers := make([]string, 0, len(s.Data[0]))
			for k := range s.Data[0] {
				headers = append(headers, k)
			}
			sort.Strings(headers)
			sv.Headers = headers
			for _, row := range s.Data {
				vals := make([]string, len(headers))
				for i, h := range headers {
					vals[i] = fmt.Sprintf("%v", row[h])
				}
				sv.Rows = append(sv.Rows, vals)
			}
		}
		view.Sections = append(view.Sections, sv)
	}
	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, view); err != nil {
		return ""
	}
	return buf.String()
}
