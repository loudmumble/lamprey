package main

import (
	"context"
	"fmt"
	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/target"
	"net"
	"os"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App struct
type App struct {
	ctx      context.Context
	capture  *capture.PacketCapture
	scanner  *scanner.Scanner
	stopChan chan struct{}
	mu       sync.Mutex
}

// NewApp creates a new App application struct
func NewApp() *App {
	return &App{
		capture: capture.NewPacketCapture(),
		scanner: scanner.NewScanner(),
	}
}

// startup is called when the app starts. The context is saved
// so we can call the runtime methods
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

// AnalyzePCAP parses a PCAP file and returns a structured report.
func (a *App) AnalyzePCAP(path string) (map[string]interface{}, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read PCAP: %w", err)
	}

	cap := capture.NewPacketCapture()
	packets, err := cap.LoadPcapBytes(data)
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
	if a.stopChan != nil {
		a.mu.Unlock()
		return fmt.Errorf("sniffing already in progress")
	}
	a.stopChan = make(chan struct{})
	a.mu.Unlock()

	go func() {
		err := a.capture.StartLiveCapture(ifaceName, func(pkt *capture.ParsedPacket) {
			select {
			case <-a.stopChan:
				return
			default:
				a.processLivePacket(pkt)
			}
		})
		if err != nil {
			runtime.EventsEmit(a.ctx, "sniffing_error", err.Error())
		}
	}()

	return nil
}

// StopSniffing stops the current live capture.
func (a *App) StopSniffing() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopChan != nil {
		close(a.stopChan)
		a.stopChan = nil
	}
}
