package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/flow"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/target"
	"github.com/loudmumble/lamprey/pkg/tls"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// guiTLSFingerprint is a reportable TLS observation for the GUI.
type guiTLSFingerprint struct {
	src, dst, sni, ja3, ja4 string
	alpn                    []string
}

func (f guiTLSFingerprint) Summary() map[string]interface{} {
	return map[string]interface{}{
		"src_ip": f.src, "dst_ip": f.dst, "sni": f.sni,
		"ja3": f.ja3, "ja4": f.ja4, "alpn": strings.Join(f.alpn, ","),
	}
}

const maxGUIPcapBytes int64 = 256 << 20 // 256 MiB

// App struct
type App struct {
	ctx         context.Context
	capture     *capture.PacketCapture
	scanner     *scanner.Scanner
	cancelSniff context.CancelFunc
	mu          sync.Mutex
}

// NewApp creates a new App application struct
func NewApp() *App {
	return &App{
		capture: capture.NewPacketCapture(),
		scanner: scanner.NewScanner().WithDefaults(),
	}
}

// startup is called when the app starts. The context is saved
// so we can call the runtime methods
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

// SelectPCAPFile opens a native OS file dialog to pick a PCAP/PCAPNG file.
func (a *App) SelectPCAPFile() (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("application context not initialized")
	}
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Open PCAP Capture",
		Filters: []runtime.FileFilter{
			{DisplayName: "Packet Captures (*.pcap, *.pcapng)", Pattern: "*.pcap;*.pcapng"},
		},
	})
}

// AnalyzePCAP parses a PCAP file and returns a structured report.
func (a *App) AnalyzePCAP(path string) (map[string]interface{}, error) {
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
	for i, d := range dissResults {
		dissections[i] = d.Summary()
	}

	// Credential detection
	det := detector.NewCredentialDetector(true)
	findings := det.ScanMany(packets)
	var credItems []reporter.SummaryItem
	for _, f := range findings {
		credItems = append(credItems, f)
	}

	// Anomaly detection
	ad := anomaly.NewAnomalyDetector(2.0)
	anomalyFindings := ad.AnalyzeMany(packets)
	var anomalyItems []reporter.SummaryItem
	for _, anom := range anomalyFindings {
		anomalyItems = append(anomalyItems, anom)
	}

	// Host identification
	ti := target.NewTargetIdentifier()
	ti.ProcessMany(packets)
	hosts := ti.GetAllHosts()
	var hostItems []reporter.SummaryItem
	for _, h := range hosts {
		hostItems = append(hostItems, h)
	}

	// Reassemble streams once for stream-based detection.
	re := reassembly.New()
	re.AddMany(packets)
	streams := re.Streams()

	// DNS tunneling/DGA
	dnsDet := dns.NewDetector()
	var dnsItems []reporter.SummaryItem
	for _, p := range packets {
		src, dst, ok := p.L4Ports()
		if !ok || (src != 53 && dst != 53) || len(p.Payload) == 0 {
			continue
		}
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

	// TLS fingerprints
	var tlsItems []reporter.SummaryItem
	for _, s := range streams {
		if tls.IsHandshake(s.Data) {
			if ch, err := tls.ParseClientHello(s.Data); err == nil {
				tlsItems = append(tlsItems, guiTLSFingerprint{
					src: s.SrcIP, dst: s.DstIP, sni: ch.SNI,
					ja3: ch.JA3(), ja4: ch.JA4(), alpn: ch.ALPN,
				})
			}
		}
	}

	// IDS signature matches (built-in ruleset)
	var idsItems []reporter.SummaryItem
	for _, s := range streams {
		for _, f := range a.scanner.ScanPayload(s.Data) {
			f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
			ff := f
			idsItems = append(idsItems, &ff)
		}
	}

	// Flows
	tr := flow.NewTracker()
	tr.AddMany(packets)
	var flowItems []reporter.SummaryItem
	for _, f := range tr.Flows() {
		flowItems = append(flowItems, f)
	}

	// Build report
	rep := reporter.NewTrafficReporter(config.FormatJSON)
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
		Signatures:  idsItems,
		Flows:       flowItems,
		Hosts:       hostItems,
		PacketCount: len(packets),
		Duration:    duration,
	})

	return report.ToDict(), nil
}
// ListInterfaces returns a list of available network interface names.
func (a *App) ListInterfaces() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 {
			names = append(names, iface.Name)
		}
	}
	return names, nil
}

// AddSignature adds a scanning rule to the live engine.
func (a *App) AddSignature(name, description, patternStr, severity string) {
	a.scanner.AddSignature(scanner.Signature{
		Name:        name,
		Description: description,
		Pattern:     []byte(patternStr),
		PatternHex:  fmt.Sprintf("%x", patternStr),
		Severity:    severity,
	})
}

// --- Internal Helper ---
func (a *App) processLivePacket(pkt *capture.ParsedPacket) {
	summary := a.capture.PacketSummary(pkt)
	
	// Scan payload for threats
	if len(pkt.Payload) > 0 {
		findings := a.scanner.ScanPayload(pkt.Payload)
		if len(findings) > 0 {
			summary["threats"] = findings
			// Emit critical alerts immediately
			for _, f := range findings {
				if f.Severity == "critical" || f.Severity == "high" {
					runtime.EventsEmit(a.ctx, "security_alert", f)
				}
			}
		}
	}
	
	runtime.EventsEmit(a.ctx, "packet_received", summary)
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
	a.mu.Unlock()

	go func() {
		defer func() {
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
		if err != nil && sniffCtx.Err() == nil && a.ctx != nil {
			runtime.EventsEmit(a.ctx, "sniffing_error", err.Error())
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
