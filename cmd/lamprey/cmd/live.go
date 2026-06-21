package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/loudmumble/lamprey/pkg/alert"
	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/scanner"
)

// liveEngine runs the per-packet detection pipeline (dissection, credentials,
// IDS, DNS tunneling/DGA, statistical + ARP/ICMP anomalies) over a live or
// replayed stream and emits findings to alert sinks. It is single-goroutine by
// contract (driven from one capture callback).
type liveEngine struct {
	diss   *dissector.ProtocolDissector
	det    *detector.CredentialDetector
	sc     *scanner.Scanner
	ad     *anomaly.AnomalyDetector
	dnsDet *dns.Detector
	sinks  []alert.Sink
}

func newLiveEngine(sinks []alert.Sink, rulesFile string, threshold float64) (*liveEngine, error) {
	sc, err := buildIDSScanner(rulesFile)
	if err != nil {
		return nil, err
	}
	if threshold <= 0 {
		threshold = 2.0
	}
	return &liveEngine{
		diss:   dissector.NewProtocolDissector(true),
		det:    detector.NewCredentialDetector(true),
		sc:     sc,
		ad:     anomaly.NewAnomalyDetector(threshold),
		dnsDet: dns.NewDetector(),
		sinks:  sinks,
	}, nil
}

// process runs the pipeline and emits findings to the configured sinks.
func (e *liveEngine) process(p *capture.ParsedPacket) (string, []alert.Event) {
	proto, events := e.detect(p)
	e.emitAll(events)
	return proto, events
}

// emitAll sends events to every configured sink.
func (e *liveEngine) emitAll(events []alert.Event) {
	for _, ev := range events {
		for _, s := range e.sinks {
			_ = s.Emit(ev)
		}
	}
}

// detect runs the pipeline for one packet and returns the detected protocol and
// alert events WITHOUT emitting them (caller may annotate then emitAll).
func (e *liveEngine) detect(p *capture.ParsedPacket) (string, []alert.Event) {
	d := e.diss.Dissect(p)
	src, dst := "", ""
	if p.IP != nil {
		src, dst = p.IP.SrcIP, p.IP.DstIP
	}
	now := time.Now()

	var events []alert.Event

	for _, f := range e.det.ScanPacket(p) {
		events = append(events, alert.Event{
			Time: now, Category: "credential", Severity: string(f.Severity),
			Name: string(f.CredentialType), Message: "credential leak: " + string(f.CredentialType),
			Src: src, Dst: dst,
		})
	}
	if len(p.Payload) > 0 {
		for _, f := range e.sc.ScanPayload(p.Payload) {
			events = append(events, alert.Event{
				Time: now, Category: "ids", Severity: f.Severity,
				Name: f.SignatureName, Message: f.Description, Src: src, Dst: dst,
			})
		}
	}
	// DNS tunneling / DGA on UDP/TCP 53.
	if sp, dp, ok := p.L4Ports(); ok && (sp == 53 || dp == 53) && len(p.Payload) > 0 {
		payload := p.Payload
		if p.TCP != nil && len(payload) > 2 {
			payload = payload[2:]
		}
		if msg, err := dns.Parse(payload); err == nil {
			for _, f := range e.dnsDet.Inspect(msg) {
				events = append(events, alert.Event{
					Time: now, Category: "dns", Severity: "high",
					Name: string(f.Type), Message: f.Reason, Src: src, Dst: dst,
				})
			}
		}
	}
	for _, a := range e.ad.Analyze(p) {
		// Only surface higher-signal anomalies as alerts (skip new_connection noise).
		if a.AnomalyType == anomaly.TypeNewConnection {
			continue
		}
		events = append(events, alert.Event{
			Time: now, Category: "anomaly", Severity: severityForScore(a.Score),
			Name: string(a.AnomalyType), Message: a.Description, Src: a.SrcIP, Dst: a.DstIP,
		})
	}

	return string(d.Protocol), events
}

func severityForScore(score float64) string {
	switch {
	case score >= 0.8:
		return "high"
	case score >= 0.5:
		return "medium"
	default:
		return "low"
	}
}

// buildAlertSinks constructs sinks from CLI options (file + webhook). A nil
// slice means "no alerting".
func buildAlertSinks(alertFile, alertFormat, alertWebhook string) ([]alert.Sink, func(), error) {
	var sinks []alert.Sink
	cleanup := func() {}
	if alertFile != "" {
		f, err := os.OpenFile(alertFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, cleanup, fmt.Errorf("open alert file: %w", err)
		}
		cleanup = func() { f.Close() }
		sinks = append(sinks, &alert.WriterSink{W: f, Format: alertFormat})
	}
	if alertWebhook != "" {
		sinks = append(sinks, alert.NewWebhookSink(alertWebhook))
	}
	return sinks, cleanup, nil
}
