package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/loudmumble/lamprey/pkg/alert"
	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/httpx"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/tls"
)

const (
	liveReassemblyIdleSec    = 10.0
	liveReassemblyFlushBytes = 64 * 1024 // 64 KiB
)

// liveEngine runs the per-packet AND windowed TCP-reassembled detection
// pipeline (dissection, credentials, IDS, HTTP de-chunk/decompress, TLS cert
// warnings, DNS tunneling/DGA, statistical + ARP/ICMP/beacon anomalies) over
// a live or replayed stream and emits findings to alert sinks.
type liveEngine struct {
	diss   *dissector.ProtocolDissector
	det    *detector.CredentialDetector
	sc     *scanner.Scanner
	ad     *anomaly.AnomalyDetector
	dnsDet *dns.Detector
	re     *reassembly.StreamReassembler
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
	re := reassembly.New()
	re.MaxStreams = 4096
	re.MaxStreamBytes = 256 * 1024 // 256 KiB cap per live half-stream
	return &liveEngine{
		diss:   dissector.NewProtocolDissector(true),
		det:    detector.NewCredentialDetector(true),
		sc:     sc,
		ad:     anomaly.NewAnomalyDetector(threshold),
		dnsDet: dns.NewDetector(),
		re:     re,
		sinks:  sinks,
	}, nil
}

// inspectStream runs credential, IDS, HTTP decoded-body, and TLS certificate
// inspection on a flushed live TCP stream.
func (e *liveEngine) inspectStream(s *reassembly.ReassembledStream, now time.Time) []alert.Event {
	var events []alert.Event
	if len(s.Data) == 0 {
		return events
	}
	// 1. Credentials across reassembled TCP segments
	for _, f := range e.det.ScanPayload(s.Data) {
		events = append(events, alert.Event{
			Time: now, Category: "credential", Severity: string(f.Severity),
			Name: string(f.CredentialType), Message: "stream credential leak: " + string(f.CredentialType),
			Src: s.SrcIP, Dst: s.DstIP,
		})
	}
	// 2. IDS signatures across reassembled TCP segments
	for _, f := range e.sc.ScanPayload(s.Data) {
		events = append(events, alert.Event{
			Time: now, Category: "ids", Severity: f.Severity,
			Name: f.SignatureName, Message: f.Description, Src: s.SrcIP, Dst: s.DstIP,
		})
	}
	// 3. HTTP decoded bodies (chunked / gzip / zlib deflate)
	for _, m := range httpx.Parse(s.Data) {
		if !m.Decoded || len(m.Body) == 0 {
			continue
		}
		for _, f := range e.det.ScanPayload(m.Body) {
			events = append(events, alert.Event{
				Time: now, Category: "credential", Severity: string(f.Severity),
				Name: string(f.CredentialType), Message: "HTTP decoded body credential leak: " + string(f.CredentialType),
				Src: s.SrcIP, Dst: s.DstIP,
			})
		}
		for _, f := range e.sc.ScanPayload(m.Body) {
			events = append(events, alert.Event{
				Time: now, Category: "ids", Severity: f.Severity,
				Name: f.SignatureName, Message: "HTTP decoded body: " + f.Description,
				Src: s.SrcIP, Dst: s.DstIP,
			})
		}
	}
	// 4. TLS certificate warnings
	if tls.IsHandshake(s.Data) {
		if ci, err := tls.ParseCertificate(s.Data); err == nil && len(ci.Warnings) > 0 {
			events = append(events, alert.Event{
				Time: now, Category: "tls_cert", Severity: "medium",
				Name: "tls_cert_warning", Message: strings.Join(ci.Warnings, "; "),
				Src: s.SrcIP, Dst: s.DstIP,
			})
		}
	}
	return events
}

// flush drains all remaining buffered TCP streams on shutdown and emits any findings.
func (e *liveEngine) flush() []alert.Event {
	now := time.Now()
	var events []alert.Event
	for _, s := range e.re.FlushAll() {
		events = append(events, e.inspectStream(s, now)...)
	}
	e.emitAll(events)
	return events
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
	// Windowed TCP reassembly: catch split-segment credentials, decoded HTTP
	// bodies, and TLS certificate warnings in live traffic.
	if p.TCP != nil && e.re != nil {
		e.re.AddPacket(p)
		for _, s := range e.re.FlushReady(p.Timestamp, liveReassemblyIdleSec, liveReassemblyFlushBytes) {
			events = append(events, e.inspectStream(s, now)...)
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

func validAlertFormat(f string) bool {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "", "jsonl", "cef", "leef", "syslog":
		return true
	}
	return false
}

// buildAlertSinks constructs sinks from CLI options (file + webhook), wrapped
// in AsyncSink for non-blocking delivery, retry, and optional deduplication.
func buildAlertSinks(alertFile, alertFormat, alertWebhook string) ([]alert.Sink, func(), error) {
	return buildAlertSinksWithDedup(alertFile, alertFormat, alertWebhook, 0)
}

func buildAlertSinksWithDedup(alertFile, alertFormat, alertWebhook string, dedupWindow time.Duration) ([]alert.Sink, func(), error) {
	if !validAlertFormat(alertFormat) {
		return nil, func() {}, fmt.Errorf("invalid --alert-format %q (use jsonl, cef, leef, syslog)", alertFormat)
	}
	var sinks []alert.Sink
	var cleanups []func()
	if alertFile != "" {
		f, err := os.OpenFile(alertFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, func() {}, fmt.Errorf("open alert file: %w", err)
		}
		as := alert.NewAsyncSink(&alert.WriterSink{W: f, Format: alertFormat}, alert.AsyncConfig{
			DedupWindow: dedupWindow,
			MaxRetries:  1,
		})
		cleanups = append(cleanups, func() {
			as.Close()
			_ = f.Close()
		})
		sinks = append(sinks, as)
	}
	if alertWebhook != "" {
		as := alert.NewAsyncSink(alert.NewWebhookSink(alertWebhook), alert.AsyncConfig{
			DedupWindow: dedupWindow,
			MaxRetries:  3,
		})
		cleanups = append(cleanups, as.Close)
		sinks = append(sinks, as)
	}
	cleanup := func() {
		for _, fn := range cleanups {
			fn()
		}
	}
	return sinks, cleanup, nil
}
