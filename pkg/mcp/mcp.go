// Package mcp provides the MCP server for Lamprey, exposing analyze,
// credentials, and hosts commands as MCP tools via stdio transport.
package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/target"
)

// MaxInputFileBytes caps PCAP/rule files read by MCP tools to prevent OOM DoS.
const MaxInputFileBytes int64 = 256 << 20 // 256 MiB

// ToolDef describes an MCP tool.
type ToolDef struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

func pcapOnlySchema() map[string]interface{} {
	return map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"pcap_file": map[string]interface{}{"type": "string", "description": "Path to the PCAP/PCAPNG file"},
		},
		"required": []string{"pcap_file"},
	}
}

// ListTools returns the available MCP tools with accurate per-tool JSON Schemas.
func ListTools() []ToolDef {
	return []ToolDef{
		{
			Name:        "lamprey_analyze",
			Description: "Analyze a PCAP file for protocols, credentials, and anomalies. Produces a full traffic analysis report.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"pcap_file":   map[string]interface{}{"type": "string", "description": "Path to the PCAP/PCAPNG file"},
					"format":      map[string]interface{}{"type": "string", "description": "Output format: json, table, csv, yaml, sarif, html"},
					"credentials": map[string]interface{}{"type": "boolean", "description": "Scan for credentials (default true)"},
					"anomalies":   map[string]interface{}{"type": "boolean", "description": "Detect anomalies (default true)"},
				},
				"required": []string{"pcap_file"},
			},
		},
		{
			Name:        "lamprey_credentials",
			Description: "Scan a PCAP file specifically for credential leaks (passwords, tokens, API keys).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"pcap_file": map[string]interface{}{"type": "string", "description": "Path to the PCAP/PCAPNG file"},
					"redact":    map[string]interface{}{"type": "boolean", "description": "Redact matched values (default true)"},
				},
				"required": []string{"pcap_file"},
			},
		},
		{
			Name:        "lamprey_hosts",
			Description: "Discover and profile hosts from a PCAP file, including OS hints, open ports, and services.",
			InputSchema: pcapOnlySchema(),
		},
		{
			Name:        "lamprey_report",
			Description: "Generate a formatted report from a PCAP file in JSON, Markdown, CSV, YAML, SARIF, or HTML format.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"pcap_file": map[string]interface{}{"type": "string", "description": "Path to the PCAP/PCAPNG file"},
					"format":    map[string]interface{}{"type": "string", "description": "Output format: json, table, csv, yaml, sarif, html"},
				},
				"required": []string{"pcap_file"},
			},
		},
		{
			Name:        "lamprey_dns",
			Description: "Parse DNS from a PCAP file and flag tunneling and DGA domains.",
			InputSchema: pcapOnlySchema(),
		},
		{
			Name:        "lamprey_tls",
			Description: "Extract TLS handshake metadata (SNI, ALPN, versions) and JA3/JA4 fingerprints from a PCAP file.",
			InputSchema: pcapOnlySchema(),
		},
		{
			Name:        "lamprey_scan",
			Description: "Run the IDS signature engine over a PCAP file (built-in rules plus an optional rules file).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"pcap_file":  map[string]interface{}{"type": "string", "description": "Path to the PCAP/PCAPNG file"},
					"rules_file": map[string]interface{}{"type": "string", "description": "Optional additional YAML/JSON/Suricata rules file"},
				},
				"required": []string{"pcap_file"},
			},
		},
		{
			Name:        "lamprey_flows",
			Description: "Build bidirectional flow/conversation records (bytes, packets, duration) from a PCAP file.",
			InputSchema: pcapOnlySchema(),
		},
	}
}

// CallTool executes an MCP tool by name.
func CallTool(name string, arguments map[string]interface{}) (string, error) {
	switch name {
	case "lamprey_analyze":
		return runAnalyze(arguments)
	case "lamprey_credentials":
		return runCredentials(arguments)
	case "lamprey_hosts":
		return runHosts(arguments)
	case "lamprey_report":
		return runAnalyze(arguments) // report is the same as analyze with format option
	case "lamprey_dns":
		return runDNS(arguments)
	case "lamprey_tls":
		return runTLS(arguments)
	case "lamprey_scan":
		return runScan(arguments)
	case "lamprey_flows":
		return runFlows(arguments)
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

// validateInputPath enforces regular-file type, MaxInputFileBytes cap, and
// optional directory confinement when LAMPREY_ALLOWED_DIR is set.
func validateInputPath(p string) (string, error) {
	cleaned := filepath.Clean(p)
	absPath, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("access file: %w", err)
	}
	if allowed := strings.TrimSpace(os.Getenv("LAMPREY_ALLOWED_DIR")); allowed != "" {
		allowedAbs, err := filepath.Abs(allowed)
		if err != nil {
			return "", fmt.Errorf("invalid LAMPREY_ALLOWED_DIR: %w", err)
		}
		if resolvedAllowed, err := filepath.EvalSymlinks(allowedAbs); err == nil {
			allowedAbs = resolvedAllowed
		}
		rel, err := filepath.Rel(allowedAbs, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", fmt.Errorf("path %q is outside allowed directory", p)
		}
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("path %q is not a regular file", p)
	}
	if fi.Size() > MaxInputFileBytes {
		return "", fmt.Errorf("file size %d exceeds limit %d", fi.Size(), MaxInputFileBytes)
	}
	return resolved, nil
}

func loadPackets(pcapPath string) ([]*capture.ParsedPacket, error) {
	safePath, err := validateInputPath(pcapPath)
	if err != nil {
		return nil, err
	}
	cap := capture.NewPacketCapture()
	packets, err := cap.LoadPcap(safePath)
	if err != nil {
		return nil, fmt.Errorf("parse PCAP: %w", err)
	}
	return packets, nil
}

func runAnalyze(arguments map[string]interface{}) (string, error) {
	pcapPath, _ := arguments["pcap_file"].(string)
	if pcapPath == "" {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}

	packets, err := loadPackets(pcapPath)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}

	fmtStr, _ := arguments["format"].(string)
	if fmtStr == "" {
		fmtStr = "json"
	}
	outputFmt := config.OutputFormat(fmtStr)

	// Protocol dissection
	diss := dissector.NewProtocolDissector(true)
	dissResults := diss.DissectMany(packets)
	dissections := make([]map[string]interface{}, len(dissResults))
	for i, d := range dissResults {
		dissections[i] = d.Summary()
	}

	// Credential detection
	var credFindings []*detector.CredentialFinding
	if doCreds, ok := arguments["credentials"].(bool); !ok || doCreds {
		det := detector.NewCredentialDetector(true)
		credFindings = det.ScanMany(packets)
	}

	// Anomaly detection
	var anomalyFindings []*anomaly.Anomaly
	if doAnomalies, ok := arguments["anomalies"].(bool); !ok || doAnomalies {
		ad := anomaly.NewAnomalyDetector(2.0)
		anomalyFindings = ad.AnalyzeMany(packets)
	}

	// Target identification
	ti := target.NewTargetIdentifier()
	ti.ProcessMany(packets)
	hosts := ti.GetAllHosts()

	// Build report
	rep := reporter.NewTrafficReporter(outputFmt)
	var credItems []reporter.SummaryItem
	for _, c := range credFindings {
		credItems = append(credItems, c)
	}
	var anomalyItems []reporter.SummaryItem
	for _, a := range anomalyFindings {
		anomalyItems = append(anomalyItems, a)
	}
	var hostItems []reporter.SummaryItem
	for _, h := range hosts {
		hostItems = append(hostItems, h)
	}

	duration := 0.0
	if len(packets) > 1 {
		duration = packets[len(packets)-1].Timestamp - packets[0].Timestamp
	}

	report := rep.BuildReport(reporter.BuildReportOpts{
		Dissections: dissections,
		Credentials: credItems,
		Anomalies:   anomalyItems,
		Hosts:       hostItems,
		PacketCount: len(packets),
		Duration:    duration,
	})

	return toJSON(map[string]interface{}{
		"status":            "completed",
		"packet_count":      len(packets),
		"duration_seconds":  duration,
		"protocols_found":   len(dissResults),
		"credentials_found": len(credFindings),
		"anomalies_found":   len(anomalyFindings),
		"hosts_discovered":  len(hosts),
		"report":            rep.Render(report),
	})
}

func runCredentials(arguments map[string]interface{}) (string, error) {
	pcapPath, _ := arguments["pcap_file"].(string)
	if pcapPath == "" {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}

	packets, err := loadPackets(pcapPath)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}

	redact := true
	if r, ok := arguments["redact"].(bool); ok {
		redact = r
	}

	det := detector.NewCredentialDetector(redact)
	findings := det.ScanMany(packets)

	if len(findings) == 0 {
		return toJSON(map[string]interface{}{"status": "clean", "credentials": []interface{}{}, "total": 0})
	}

	creds := make([]map[string]interface{}, len(findings))
	for i, f := range findings {
		creds[i] = f.Summary()
	}
	return toJSON(map[string]interface{}{"status": "found", "credentials": creds, "total": len(findings)})
}

func runHosts(arguments map[string]interface{}) (string, error) {
	pcapPath, _ := arguments["pcap_file"].(string)
	if pcapPath == "" {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}

	packets, err := loadPackets(pcapPath)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}

	ti := target.NewTargetIdentifier()
	ti.ProcessMany(packets)
	allHosts := ti.GetAllHosts()

	if len(allHosts) == 0 {
		return toJSON(map[string]interface{}{"status": "none_found", "hosts": []interface{}{}, "total": 0})
	}

	hostData := make([]map[string]interface{}, len(allHosts))
	for i, h := range allHosts {
		ports := make([]string, 0)
		for p := range h.Services {
			ports = append(ports, fmt.Sprintf("%d", p))
		}
		sort.Strings(ports)
		hostData[i] = map[string]interface{}{
			"ip":            h.IP,
			"os_hints":      h.OSHints,
			"ports":         ports,
			"total_packets": h.TotalPackets,
		}
	}

	return toJSON(map[string]interface{}{"status": "completed", "hosts": hostData, "total": len(allHosts)})
}

func toJSON(v interface{}) (string, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}
