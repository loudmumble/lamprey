package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/fingerprint"
	"github.com/loudmumble/lamprey/pkg/flow"
	"github.com/loudmumble/lamprey/pkg/httpx"
	"github.com/loudmumble/lamprey/pkg/mlanomaly"
	"github.com/loudmumble/lamprey/pkg/oui"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/target"
	"github.com/loudmumble/lamprey/pkg/tls"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type guiSummaryItem struct{ m map[string]interface{} }

func (g guiSummaryItem) Summary() map[string]interface{} { return g.m }

const (
	maxGUIPcapBytes          int64 = 256 << 20 // 256 MiB
	guiLiveReassemblyIdleSec       = 10.0
	guiLiveReassemblyBytes         = 64 * 1024
)

type liveState struct {
	diss   *dissector.ProtocolDissector
	det    *detector.CredentialDetector
	ad     *anomaly.AnomalyDetector
	dnsDet *dns.Detector
	re     *reassembly.StreamReassembler
}

func newLiveState() *liveState {
	re := reassembly.New()
	re.MaxStreams = 4096
	re.MaxStreamBytes = 256 * 1024
	return &liveState{
		diss:   dissector.NewProtocolDissector(true),
		det:    detector.NewCredentialDetector(true),
		ad:     anomaly.NewAnomalyDetector(2.0),
		dnsDet: dns.NewDetector(),
		re:     re,
	}
}

// App struct is the Wails desktop backend bound to the frontend.
type App struct {
	ctx         context.Context
	capture     *capture.PacketCapture
	scanner     *scanner.Scanner
	cancelSniff context.CancelFunc
	live        *liveState
	mu          sync.Mutex
}

// NewApp creates a new App application struct.
func NewApp() *App {
	return &App{
		capture: capture.NewPacketCapture(),
		scanner: scanner.NewScanner().WithDefaults(),
		live:    newLiveState(),
	}
}

// startup is called when the app starts. The context is saved under lock.
func (a *App) startup(ctx context.Context) {
	a.mu.Lock()
	a.ctx = ctx
	a.mu.Unlock()
}

func (a *App) getCtx() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ctx
}

func (a *App) emitEvent(name string, data ...interface{}) {
	ctx := a.getCtx()
	if ctx == nil {
		return
	}
	runtime.EventsEmit(ctx, name, data...)
}

func tlsVersionStr(ch *tls.ClientHello) string {
	ver := ch.LegacyVersion
	for _, sv := range ch.SupportedVersions {
		if sv > ver && sv <= 0x0304 {
			ver = sv
		}
	}
	switch ver {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	default:
		return "unknown"
	}
}

// SelectPCAPFile opens a native OS file dialog to pick a PCAP/PCAPNG file.
func (a *App) SelectPCAPFile() (string, error) {
	ctx := a.getCtx()
	if ctx == nil {
		return "", fmt.Errorf("application context not initialized")
	}
	return runtime.OpenFileDialog(ctx, runtime.OpenDialogOptions{
		Title: "Open PCAP Capture",
		Filters: []runtime.FileFilter{
			{DisplayName: "Packet Captures (*.pcap, *.pcapng)", Pattern: "*.pcap;*.pcapng"},
		},
	})
}

// buildReport runs the full v2 analysis pipeline on a PCAP file.
func (a *App) buildReport(path string, outFmt config.OutputFormat) (*reporter.TrafficReport, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read PCAP: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", path)
	}
	if fi.Size() > maxGUIPcapBytes {
		return nil, fmt.Errorf("PCAP file exceeds %d byte limit", maxGUIPcapBytes)
	}

	cap := capture.NewPacketCapture()
	packets, err := cap.LoadPcap(path)
	if err != nil {
		return nil, fmt.Errorf("parse PCAP: %w", err)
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

	// Reassemble TCP streams once for stream-based detection.
	re := reassembly.New()
	re.AddMany(packets)
	streams := re.Streams()

	// Credential detection (reassembled TCP + non-TCP + decoded HTTP)
	det := detector.NewCredentialDetector(true)
	var credItems []reporter.SummaryItem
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

	// Anomaly detection (statistical + ARP/ICMP/beacon)
	ad := anomaly.NewAnomalyDetector(2.0)
	var anomalyItems []reporter.SummaryItem
	for _, anom := range ad.AnalyzeMany(packets) {
		anomalyItems = append(anomalyItems, anom)
	}

	// DNS tunneling/DGA + DoH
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

	// TLS fingerprints & certificates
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
		tlsItems = append(tlsItems, guiSummaryItem{map[string]interface{}{
			"src_ip": src, "dst_ip": dst, "sni": ch.SNI,
			"version": tlsVersionStr(ch),
			"ja3": ja3, "ja4": ch.JA4(), "alpn": strings.Join(ch.ALPN, ","),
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
				tlsCertItems = append(tlsCertItems, guiSummaryItem{map[string]interface{}{
					"src_ip": s.SrcIP, "dst_ip": s.DstIP,
					"subject": ci.Subject, "issuer": ci.Issuer,
					"expired": ci.Expired, "self_signed": ci.SelfSigned,
					"key_bits": ci.PublicKeyBits, "warnings": strings.Join(ci.Warnings, "; "),
				}})
			}
		}
	}

	// IDS signature matches (streams + non-TCP + decoded HTTP)
	var idsItems []reporter.SummaryItem
	for _, s := range streams {
		for _, f := range a.scanner.ScanPayload(s.Data) {
			f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
			ff := f
			idsItems = append(idsItems, &ff)
		}
	}

	// HTTP transactions + decoded body scanning
	var httpItems []reporter.SummaryItem
	for _, s := range streams {
		for _, m := range httpx.Parse(s.Data) {
			httpItems = append(httpItems, guiSummaryItem{m.Summary(s.SrcIP, s.DstIP)})
			if !m.Decoded || len(m.Body) == 0 {
				continue
			}
			for _, f := range det.ScanPayload(m.Body) {
				f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
				credItems = append(credItems, f)
			}
			for _, f := range a.scanner.ScanPayload(m.Body) {
				f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
				ff := f
				idsItems = append(idsItems, &ff)
			}
		}
	}

	// Per-packet DNS, DoH-by-IP, TLS fallback, non-TCP IDS, enrichment, rollups
	type enrichAcc struct {
		mac string
		fp  *fingerprint.Result
	}
	enrichByIP := map[string]*enrichAcc{}
	var enrichOrder []string
	talkerBytes := map[string]int{}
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
			for _, f := range a.scanner.ScanPayload(p.Payload) {
				if p.IP != nil {
					f.SrcIP, f.DstIP = p.IP.SrcIP, p.IP.DstIP
				}
				ff := f
				idsItems = append(idsItems, &ff)
			}
		}
	}

	// Host enrichment
	var enrichItems []reporter.SummaryItem
	for _, ip := range enrichOrder {
		ea := enrichByIP[ip]
		vendor := ""
		if ea.mac != "" {
			vendor = oui.Describe(ea.mac)
		}
		osStr := ""
		if ea.fp != nil {
			osStr = ea.fp.OS
		}
		enrichItems = append(enrichItems, guiSummaryItem{map[string]interface{}{
			"ip": ip, "mac": ea.mac, "vendor": vendor, "os": osStr,
		}})
	}

	// Top-5 rollups
	var rollupItems []reporter.SummaryItem
	type skv struct {
		k string
		v int
	}
	top5 := func(m map[string]int) []skv {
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
	for _, kv := range top5(talkerBytes) {
		rollupItems = append(rollupItems, guiSummaryItem{map[string]interface{}{"metric": "top_talker", "key": kv.k, "value": kv.v}})
	}
	for _, kv := range top5(protoCounts) {
		rollupItems = append(rollupItems, guiSummaryItem{map[string]interface{}{"metric": "top_protocol", "key": kv.k, "value": kv.v}})
	}

	// Flows & ML anomalies
	tr := flow.NewTracker()
	tr.AddMany(packets)
	allFlows := tr.Flows()
	var flowItems []reporter.SummaryItem
	for _, f := range allFlows {
		flowItems = append(flowItems, f)
	}
	var mlItems []reporter.SummaryItem
	if len(allFlows) >= 8 {
		data := make([][]float64, len(allFlows))
		for i, f := range allFlows {
			data[i] = []float64{
				float64(f.TxBytes), float64(f.RxBytes),
				float64(f.Packets()), f.Duration(), float64(f.DstPort),
			}
		}
		for _, s := range mlanomaly.TopAnomalies(data, 10, 1337) {
			if s.Score < 0.5 {
				continue
			}
			f := allFlows[s.Index]
			sev := "low"
			if s.Score >= 0.7 {
				sev = "high"
			} else if s.Score >= 0.6 {
				sev = "medium"
			}
			mlItems = append(mlItems, guiSummaryItem{map[string]interface{}{
				"flow":     fmt.Sprintf("%s:%d->%s:%d", f.SrcIP, f.SrcPort, f.DstIP, f.DstPort),
				"proto":    f.Proto,
				"bytes":    f.Bytes(),
				"packets":  f.Packets(),
				"score":    float64(int(s.Score*1000)) / 1000.0,
				"severity": sev,
			}})
		}
	}

	// Host identification
	ti := target.NewTargetIdentifier()
	ti.ProcessMany(packets)
	var hostItems []reporter.SummaryItem
	for _, h := range ti.GetAllHosts() {
		hostItems = append(hostItems, h)
	}

	rep := reporter.NewTrafficReporter(outFmt)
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
		MLAnomalies: mlItems,
		Hosts:       hostItems,
		PacketCount: len(packets),
		Duration:    duration,
	})
	return report, nil
}

// AnalyzePCAP parses a PCAP file and returns a structured report dictionary.
func (a *App) AnalyzePCAP(path string) (map[string]interface{}, error) {
	report, err := a.buildReport(path, config.FormatJSON)
	if err != nil {
		return nil, err
	}
	return report.ToDict(), nil
}

// ExportReport analyzes pcapPath and saves the rendered report in the chosen
// format via a native Save File dialog.
func (a *App) ExportReport(pcapPath, format string) (string, error) {
	outFmt := config.OutputFormat(strings.ToLower(strings.TrimSpace(format)))
	if !outFmt.IsValid() {
		return "", fmt.Errorf("invalid export format %q (use json, table, csv, yaml, sarif, html)", format)
	}
	ctx := a.getCtx()
	if ctx == nil {
		return "", fmt.Errorf("application context not initialized")
	}
	ext := string(outFmt)
	if outFmt == config.FormatTable {
		ext = "md"
	}
	savePath, err := runtime.SaveFileDialog(ctx, runtime.SaveDialogOptions{
		Title:           "Export Lamprey Report",
		DefaultFilename: "lamprey-report." + ext,
	})
	if err != nil || savePath == "" {
		return "", err
	}
	report, err := a.buildReport(pcapPath, outFmt)
	if err != nil {
		return "", err
	}
	rep := reporter.NewTrafficReporter(outFmt)
	rendered := rep.Render(report)
	if err := os.WriteFile(savePath, []byte(rendered+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}
	return savePath, nil
}

// ListInterfaces returns a list of available UP network interface names.
func (a *App) ListInterfaces() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 {
			names = append(names, iface.Name)
		}
	}
	return names, nil
}

// ListSignatures returns all currently loaded IDS signatures.
func (a *App) ListSignatures() []scanner.Signature {
	sigs := a.scanner.ListSignatures()
	if sigs == nil {
		return []scanner.Signature{}
	}
	return sigs
}

// AddSignature validates and adds a scanning rule to the IDS engine.
func (a *App) AddSignature(name, description, patternStr, severity string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("signature name is required")
	}
	if patternStr == "" {
		return fmt.Errorf("signature pattern is required")
	}
	sev := strings.ToLower(strings.TrimSpace(severity))
	switch sev {
	case "low", "medium", "high", "critical":
	case "":
		sev = "medium"
	default:
		return fmt.Errorf("invalid severity %q (use low, medium, high, critical)", severity)
	}
	for _, existing := range a.scanner.ListSignatures() {
		if strings.EqualFold(existing.Name, name) {
			return fmt.Errorf("signature %q already exists", name)
		}
	}
	pat := []byte(patternStr)
	a.scanner.AddSignature(scanner.Signature{
		Name:        name,
		Description: strings.TrimSpace(description),
		Pattern:     pat,
		PatternHex:  hex.EncodeToString(pat),
		Severity:    sev,
	})
	return nil
}

// RemoveSignature removes a signature by name. Returns true if removed.
func (a *App) RemoveSignature(name string) bool {
	return a.scanner.RemoveSignature(name)
}

// LoadRulesFile opens a file dialog to load additional YAML/JSON/Suricata rules.
func (a *App) LoadRulesFile() (int, error) {
	ctx := a.getCtx()
	if ctx == nil {
		return 0, fmt.Errorf("application context not initialized")
	}
	path, err := runtime.OpenFileDialog(ctx, runtime.OpenDialogOptions{
		Title: "Load IDS Rules File",
		Filters: []runtime.FileFilter{
			{DisplayName: "IDS Rules (*.yaml, *.yml, *.json, *.rules, *.suricata)", Pattern: "*.yaml;*.yml;*.json;*.rules;*.suricata"},
		},
	})
	if err != nil || path == "" {
		return 0, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxGUIPcapBytes {
		return 0, fmt.Errorf("invalid rules file %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return a.scanner.LoadRulesAuto(path, data)
}

func (a *App) inspectLiveStream(ls *liveState, s *reassembly.ReassembledStream) {
	if len(s.Data) == 0 {
		return
	}
	for _, m := range httpx.Parse(s.Data) {
		if !m.Decoded || len(m.Body) == 0 {
			continue
		}
		for _, f := range ls.det.ScanPayload(m.Body) {
			a.emitEvent("security_alert", scanner.Finding{
				SignatureName: "Credential: " + string(f.CredentialType),
				Severity:      string(f.Severity),
				Description:   "HTTP decoded body credential leak",
				SrcIP:         s.SrcIP,
				DstIP:         s.DstIP,
			})
		}
		for _, f := range a.scanner.ScanPayload(m.Body) {
			f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
			a.emitEvent("security_alert", f)
		}
	}
	if tls.IsHandshake(s.Data) {
		if ci, err := tls.ParseCertificate(s.Data); err == nil && len(ci.Warnings) > 0 {
			a.emitEvent("security_alert", scanner.Finding{
				SignatureName: "TLS Certificate Warning",
				Severity:      "medium",
				Description:   strings.Join(ci.Warnings, "; "),
				SrcIP:         s.SrcIP,
				DstIP:         s.DstIP,
			})
		}
	}
}

// processLivePacket runs full dissection, IDS, credentials, DNS/DoH, anomaly,
// and windowed TCP reassembly for one live packet and emits events to the UI.
func (a *App) processLivePacket(pkt *capture.ParsedPacket) {
	a.mu.Lock()
	ls := a.live
	if ls == nil {
		ls = newLiveState()
		a.live = ls
	}
	a.mu.Unlock()

	summary := a.capture.PacketSummary(pkt)
	d := ls.diss.Dissect(pkt)
	if d != nil && string(d.Protocol) != "" && string(d.Protocol) != "UNKNOWN" {
		summary["protocol"] = string(d.Protocol)
	}
	src, dst := "", ""
	if pkt.IP != nil {
		src, dst = pkt.IP.SrcIP, pkt.IP.DstIP
	}
	sp, dp, hasPorts := pkt.L4Ports()
	if hasPorts {
		summary["src_port"] = sp
		summary["dst_port"] = dp
	}
	if pkt.TCP != nil {
		var fl []string
		if pkt.TCP.Flags&capture.TCPSyn != 0 {
			fl = append(fl, "SYN")
		}
		if pkt.TCP.Flags&capture.TCPAck != 0 {
			fl = append(fl, "ACK")
		}
		if pkt.TCP.Flags&capture.TCPPsh != 0 {
			fl = append(fl, "PSH")
		}
		if pkt.TCP.Flags&capture.TCPFin != 0 {
			fl = append(fl, "FIN")
		}
		if pkt.TCP.Flags&capture.TCPRst != 0 {
			fl = append(fl, "RST")
		}
		if pkt.TCP.Flags&capture.TCPUrg != 0 {
			fl = append(fl, "URG")
		}
		summary["flags"] = strings.Join(fl, ",")
	}

	var threats []scanner.Finding
	// 1. IDS signatures
	if len(pkt.Payload) > 0 {
		for _, f := range a.scanner.ScanPayload(pkt.Payload) {
			f.SrcIP, f.DstIP = src, dst
			threats = append(threats, f)
		}
	}
	// 2. Credentials
	for _, f := range ls.det.ScanPacket(pkt) {
		threats = append(threats, scanner.Finding{
			SignatureName: "Credential: " + string(f.CredentialType),
			Severity:      string(f.Severity),
			Description:   "Cleartext credential detected (" + string(f.CredentialType) + ")",
			SrcIP:         src,
			DstIP:         dst,
		})
	}
	// 3. DNS tunneling/DGA + DoH
	if hasPorts && (sp == 53 || dp == 53) && len(pkt.Payload) > 0 {
		payload := pkt.Payload
		if pkt.TCP != nil && len(payload) > 2 {
			payload = payload[2:]
		}
		if msg, err := dns.Parse(payload); err == nil {
			for _, f := range ls.dnsDet.Inspect(msg) {
				threats = append(threats, scanner.Finding{
					SignatureName: "DNS: " + string(f.Type),
					Severity:      "high",
					Description:   f.Reason,
					SrcIP:         src,
					DstIP:         dst,
				})
			}
		}
	}
	if hasPorts && dp == 443 && pkt.IP != nil {
		if f, ok := dns.CheckDoH(dst, dp, ""); ok {
			threats = append(threats, scanner.Finding{
				SignatureName: "DNS: " + string(f.Type),
				Severity:      "medium",
				Description:   f.Reason,
				SrcIP:         src,
				DstIP:         dst,
			})
		}
	}
	// 4. Statistical / ARP / ICMP / Beacon anomalies
	for _, anom := range ls.ad.Analyze(pkt) {
		if anom.AnomalyType == anomaly.TypeNewConnection {
			continue
		}
		sev := "medium"
		if anom.Score >= 0.8 {
			sev = "high"
		}
		threats = append(threats, scanner.Finding{
			SignatureName: "Anomaly: " + string(anom.AnomalyType),
			Severity:      sev,
			Description:   anom.Description,
			SrcIP:         anom.SrcIP,
			DstIP:         anom.DstIP,
		})
	}
	// 5. Windowed TCP reassembly
	if pkt.TCP != nil && ls.re != nil {
		ls.re.AddPacket(pkt)
		for _, s := range ls.re.FlushReady(pkt.Timestamp, guiLiveReassemblyIdleSec, guiLiveReassemblyBytes) {
			a.inspectLiveStream(ls, s)
		}
	}

	if len(threats) > 0 {
		summary["threats"] = threats
		for _, f := range threats {
			if f.Severity == "critical" || f.Severity == "high" || f.Severity == "medium" {
				a.emitEvent("security_alert", f)
			}
		}
	}

	a.emitEvent("packet_received", summary)
}

// StartSniffing begins a live capture on the given interface and streams packets to the GUI.
func (a *App) StartSniffing(ifaceName string) error {
	a.mu.Lock()
	if a.cancelSniff != nil {
		a.mu.Unlock()
		return fmt.Errorf("sniffing already in progress")
	}
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	sniffCtx, cancel := context.WithCancel(baseCtx)
	a.cancelSniff = cancel
	ls := newLiveState()
	a.live = ls
	a.mu.Unlock()

	go func() {
		defer func() {
			for _, s := range ls.re.FlushAll() {
				a.inspectLiveStream(ls, s)
			}
			a.mu.Lock()
			a.cancelSniff = nil
			a.mu.Unlock()
		}()
		err := a.capture.StartLiveCaptureCtx(sniffCtx, ifaceName, func(pkt *capture.ParsedPacket) bool {
			if sniffCtx.Err() != nil {
				return false
			}
			a.processLivePacket(pkt)
			return true
		})
		if err != nil && sniffCtx.Err() == nil {
			a.emitEvent("sniffing_error", err.Error())
		}
	}()

	return nil
}

// StopSniffing stops the current live capture.
func (a *App) StopSniffing() {
	a.mu.Lock()
	cancel := a.cancelSniff
	a.cancelSniff = nil
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}
