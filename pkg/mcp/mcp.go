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
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/fingerprint"
	"github.com/loudmumble/lamprey/pkg/flow"
	"github.com/loudmumble/lamprey/pkg/httpx"
	"github.com/loudmumble/lamprey/pkg/oui"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/target"
	"github.com/loudmumble/lamprey/pkg/tls"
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

type mapSummaryItem struct{ m map[string]interface{} }

func (s mapSummaryItem) Summary() map[string]interface{} { return s.m }

func runAnalyze(arguments map[string]interface{}) (string, error) {
	pcapPath, _ := arguments["pcap_file"].(string)
	if pcapPath == "" {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}

	fmtStr, _ := arguments["format"].(string)
	if fmtStr == "" {
		fmtStr = "json"
	}
	outputFmt := config.OutputFormat(fmtStr)
	if !outputFmt.IsValid() {
		return toJSON(map[string]interface{}{"error": fmt.Sprintf("invalid format %q (use json, table, csv, yaml, sarif, html)", fmtStr)})
	}

	packets, err := loadPackets(pcapPath)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}

	// Protocol dissection
	diss := dissector.NewProtocolDissector(true)
	dissResults := diss.DissectMany(packets)
	dissections := make([]map[string]interface{}, len(dissResults))
	protoCounts := map[string]int{}
	for i, d := range dissResults {
		s := d.Summary()
		dissections[i] = s
		if proto, ok := s["protocol"].(string); ok && proto != "" {
			protoCounts[proto]++
		}
	}

	// TCP stream reassembly
	re := reassembly.New()
	re.AddMany(packets)
	streams := re.Streams()

	// Credential detection (reassembled TCP + non-TCP + decoded HTTP)
	doCreds, okCreds := arguments["credentials"].(bool)
	if !okCreds {
		doCreds = true
	}
	var credItems []reporter.SummaryItem
	var det *detector.CredentialDetector
	if doCreds {
		det = detector.NewCredentialDetector(true)
		for _, s := range streams {
			for _, f := range det.ScanPayload(s.Data) {
				f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
				f.SrcPort, f.DstPort = s.SrcPort, s.DstPort
				credItems = append(credItems, f)
			}
		}
		for _, p := range packets {
			if p.TCP != nil {
				continue
			}
			for _, f := range det.ScanPacket(p) {
				credItems = append(credItems, f)
			}
		}
	}

	// Anomaly detection (statistical + ARP/ICMP/beacon)
	var anomalyItems []reporter.SummaryItem
	if doAnomalies, ok := arguments["anomalies"].(bool); !ok || doAnomalies {
		ad := anomaly.NewAnomalyDetector(2.0)
		for _, a := range ad.AnalyzeMany(packets) {
			anomalyItems = append(anomalyItems, a)
		}
	}

	// DNS threats + DoH
	dnsDet := dns.NewDetector()
	var dnsItems []reporter.SummaryItem
	seenDoH := map[string]bool{}
	addDoH := func(f *dns.Finding) {
		key := string(f.Type) + "|" + f.Domain
		if !seenDoH[key] {
			seenDoH[key] = true
			dnsItems = append(dnsItems, f)
		}
	}

	// TLS handshakes + certificates
	var tlsItems []reporter.SummaryItem
	var tlsCertItems []reporter.SummaryItem
	seenTLS := map[string]bool{}
	addTLS := func(ch *tls.ClientHello, src, dst string, dstPort int) {
		ja3 := ch.JA3()
		key := src + "|" + dst + "|" + ja3
		if seenTLS[key] {
			return
		}
		seenTLS[key] = true
		tlsItems = append(tlsItems, mapSummaryItem{map[string]interface{}{
			"src_ip": src, "dst_ip": dst, "sni": ch.SNI,
			"ja3": ja3, "ja4": ch.JA4(),
			"version": tlsVersionName(ch), "alpn": strings.Join(ch.ALPN, ","),
		}})
		if f, ok := dns.CheckDoH(dst, dstPort, ch.SNI); ok {
			addDoH(f)
		}
	}
	for _, s := range streams {
		if tls.IsHandshake(s.Data) {
			if ch, err := tls.ParseClientHello(s.Data); err == nil {
				addTLS(ch, s.SrcIP, s.DstIP, s.DstPort)
			}
			if ci, err := tls.ParseCertificate(s.Data); err == nil {
				tlsCertItems = append(tlsCertItems, mapSummaryItem{map[string]interface{}{
					"src_ip": s.SrcIP, "dst_ip": s.DstIP,
					"subject": ci.Subject, "issuer": ci.Issuer,
					"expired": ci.Expired, "self_signed": ci.SelfSigned,
					"key_bits": ci.PublicKeyBits, "warnings": strings.Join(ci.Warnings, "; "),
				}})
			}
		}
	}

	// IDS signatures (default rules) + HTTP transactions & decoded body scanning
	sc := scanner.NewScanner().WithDefaults()
	var idsItems []reporter.SummaryItem
	for _, s := range streams {
		for _, f := range sc.ScanPayload(s.Data) {
			f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
			ff := f
			idsItems = append(idsItems, &ff)
		}
	}
	var httpItems []reporter.SummaryItem
	for _, s := range streams {
		for _, m := range httpx.Parse(s.Data) {
			httpItems = append(httpItems, mapSummaryItem{m.Summary(s.SrcIP, s.DstIP)})
			if !m.Decoded || len(m.Body) == 0 {
				continue
			}
			if det != nil {
				for _, f := range det.ScanPayload(m.Body) {
					f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
					credItems = append(credItems, f)
				}
			}
			for _, f := range sc.ScanPayload(m.Body) {
				f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
				ff := f
				idsItems = append(idsItems, &ff)
			}
		}
	}

	// Per-packet DNS, TLS fallback, non-TCP IDS, enrichment, rollups
	type enrichAcc struct {
		mac string
		fp  *fingerprint.Result
	}
	enrichByIP := map[string]*enrichAcc{}
	var enrichOrder []string
	talkerBytes := map[string]int{}
	portCounts := map[int]int{}
	for _, p := range packets {
		if p.IP != nil {
			ea, ok := enrichByIP[p.IP.SrcIP]
			if !ok {
				ea = &enrichAcc{}
				enrichByIP[p.IP.SrcIP] = ea
				enrichOrder = append(enrichOrder, p.IP.SrcIP)
			}
			if p.Ethernet != nil && ea.mac == "" {
				ea.mac = p.Ethernet.SrcMAC
			}
			if p.TCP != nil && ea.fp == nil {
				if fp := fingerprint.FromSYN(p.TCP, p.IP.TTL); fp != nil {
					ea.fp = fp
				}
			}
			talkerBytes[p.IP.SrcIP] += len(p.RawData)
		}
		sp, dp, hasPorts := p.L4Ports()
		if hasPorts {
			if dp > 0 {
				portCounts[dp]++
			}
			if dp == 443 && p.IP != nil {
				if f, ok := dns.CheckDoH(p.IP.DstIP, dp, ""); ok {
					addDoH(f)
				}
			}
			if (sp == 53 || dp == 53) && len(p.Payload) > 0 {
				payload := p.Payload
				if p.TCP != nil && len(payload) > 2 {
					payload = payload[2:]
				}
				if msg, err := dns.Parse(payload); err == nil {
					for _, f := range dnsDet.Inspect(msg) {
						dnsItems = append(dnsItems, f)
					}
				}
			}
		}
		if len(p.Payload) > 0 && tls.IsHandshake(p.Payload) && p.IP != nil {
			if ch, err := tls.ParseClientHello(p.Payload); err == nil {
				addTLS(ch, p.IP.SrcIP, p.IP.DstIP, dp)
			}
		}
		if p.TCP == nil && len(p.Payload) > 0 {
			for _, f := range sc.ScanPayload(p.Payload) {
				if p.IP != nil {
					f.SrcIP, f.DstIP = p.IP.SrcIP, p.IP.DstIP
				}
				ff := f
				idsItems = append(idsItems, &ff)
			}
		}
	}

	// Bidirectional flows
	tr := flow.NewTracker()
	tr.AddMany(packets)
	var flowItems []reporter.SummaryItem
	for _, f := range tr.Flows() {
		flowItems = append(flowItems, f)
	}

	// Host enrichment
	var enrichItems []reporter.SummaryItem
	for _, ip := range enrichOrder {
		a := enrichByIP[ip]
		vendor := ""
		if a.mac != "" {
			vendor = oui.Describe(a.mac)
		}
		osStr := ""
		if a.fp != nil {
			osStr = a.fp.OS
		}
		enrichItems = append(enrichItems, mapSummaryItem{map[string]interface{}{
			"ip": ip, "mac": a.mac, "vendor": vendor, "os": osStr,
		}})
	}

	// Top-5 talkers / protocols rollups
	var rollupItems []reporter.SummaryItem
	type skv struct {
		k string
		v int
	}
	topStr := func(m map[string]int) []skv {
		s := make([]skv, 0, len(m))
		for k, v := range m {
			s = append(s, skv{k, v})
		}
		sort.Slice(s, func(i, j int) bool {
			if s[i].v != s[j].v {
				return s[i].v > s[j].v
			}
			return s[i].k < s[j].k
		})
		if len(s) > 5 {
			s = s[:5]
		}
		return s
	}
	for _, kv := range topStr(talkerBytes) {
		rollupItems = append(rollupItems, mapSummaryItem{map[string]interface{}{"metric": "top_talker", "key": kv.k, "value": kv.v}})
	}
	for _, kv := range topStr(protoCounts) {
		rollupItems = append(rollupItems, mapSummaryItem{map[string]interface{}{"metric": "top_protocol", "key": kv.k, "value": kv.v}})
	}

	// Target identification
	ti := target.NewTargetIdentifier()
	ti.ProcessMany(packets)
	hosts := ti.GetAllHosts()
	var hostItems []reporter.SummaryItem
	for _, h := range hosts {
		hostItems = append(hostItems, h)
	}

	// Build report
	rep := reporter.NewTrafficReporter(outputFmt)
	duration := 0.0
	if len(packets) > 1 {
		duration = packets[len(packets)-1].Timestamp - packets[0].Timestamp
	}

	report := rep.BuildReport(reporter.BuildReportOpts{
		Dissections: dissections,
		Credentials: credItems,
		Anomalies:   anomalyItems,
		DNSThreats:  dnsItems,
		TLSInfo:     tlsItems,
		TLSCerts:    tlsCertItems,
		Signatures:  idsItems,
		HTTPTxns:    httpItems,
		Flows:       flowItems,
		Enrichment:  enrichItems,
		Rollups:     rollupItems,
		Hosts:       hostItems,
		PacketCount: len(packets),
		Duration:    duration,
	})

	return toJSON(map[string]interface{}{
		"status":                  "completed",
		"packet_count":            len(packets),
		"duration_seconds":        duration,
		"protocols_found":         len(dissResults),
		"credentials_found":       len(credItems),
		"anomalies_found":         len(anomalyItems),
		"dns_threats_found":       len(dnsItems),
		"tls_handshakes_found":    len(tlsItems),
		"ids_matches_found":       len(idsItems),
		"http_transactions_found": len(httpItems),
		"flows_found":             len(flowItems),
		"hosts_discovered":        len(hosts),
		"report":                  rep.Render(report),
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
		portNums := make([]int, 0, len(h.Services))
		for p := range h.Services {
			portNums = append(portNums, p)
		}
		sort.Ints(portNums)
		ports := make([]string, len(portNums))
		for j, p := range portNums {
			ports[j] = fmt.Sprintf("%d", p)
		}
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
