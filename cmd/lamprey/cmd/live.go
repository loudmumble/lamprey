package cmd

import (
	"fmt"
	"net/url"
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
	"github.com/loudmumble/lamprey/pkg/ioc"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/tls"
)

const (
	liveReassemblyIdleSec    = 10.0
	liveReassemblyFlushBytes = 64 * 1024 // 64 KiB
	maxLiveFlowEmitted       = 4096
)

// liveEngineOptions configures optional detection modules on a liveEngine.
type liveEngineOptions struct {
	RulesFile    string
	SuricataFile string
	IOCFile      string
	Threshold    float64
}

// liveEngine runs the per-packet AND windowed TCP-reassembled detection
// pipeline (dissection, credentials, IDS, Suricata rules, IOCs, HTTP
// de-chunk/decompress, TLS JA3/JA4 & cert warnings, DNS tunneling/DGA/DoH,
// statistical + ARP/ICMP/beacon anomalies) over a live or replayed stream and
// emits findings to alert sinks.
type liveEngine struct {
	diss        *dissector.ProtocolDissector
	det         *detector.CredentialDetector
	sc          *scanner.Scanner
	ruleEng     *scanner.RuleEngine
	iocDB       *ioc.DB
	ad          *anomaly.AnomalyDetector
	dnsDet      *dns.Detector
	re          *reassembly.StreamReassembler
	sinks       []alert.Sink
	flowEmitted map[string]map[string]bool
	seenIOC     map[string]bool
	seenDoH     map[string]bool
}

func newLiveEngine(sinks []alert.Sink, rulesFile string, threshold float64) (*liveEngine, error) {
	return newLiveEngineWithOpts(sinks, liveEngineOptions{
		RulesFile: rulesFile,
		Threshold: threshold,
	})
}

func newLiveEngineWithOpts(sinks []alert.Sink, opts liveEngineOptions) (*liveEngine, error) {
	sc, err := buildIDSScanner(opts.RulesFile)
	if err != nil {
		return nil, err
	}
	var ruleEng *scanner.RuleEngine
	if opts.SuricataFile != "" {
		data, err := os.ReadFile(opts.SuricataFile)
		if err != nil {
			return nil, fmt.Errorf("read suricata rules: %w", err)
		}
		ruleEng = scanner.NewRuleEngine()
		if _, err := ruleEng.LoadSuricataRulesFull(data); err != nil {
			return nil, fmt.Errorf("parse suricata rules: %w", err)
		}
	}
	var iocDB *ioc.DB
	if opts.IOCFile != "" {
		data, err := os.ReadFile(opts.IOCFile)
		if err != nil {
			return nil, fmt.Errorf("read IOC file: %w", err)
		}
		iocDB = ioc.New()
		iocDB.Load(data)
	}
	threshold := opts.Threshold
	if threshold <= 0 {
		threshold = 2.0
	}
	re := reassembly.New()
	re.MaxStreams = 4096
	re.MaxStreamBytes = 256 * 1024 // 256 KiB cap per live half-stream
	return &liveEngine{
		diss:        dissector.NewProtocolDissector(true),
		det:         detector.NewCredentialDetector(true),
		sc:          sc,
		ruleEng:     ruleEng,
		iocDB:       iocDB,
		ad:          anomaly.NewAnomalyDetector(threshold),
		dnsDet:      dns.NewDetector(),
		re:          re,
		sinks:       sinks,
		flowEmitted: make(map[string]map[string]bool),
		seenIOC:     make(map[string]bool),
		seenDoH:     make(map[string]bool),
	}, nil
}

func (e *liveEngine) markFlowEmitted(flowKey, findingKey string) bool {
	if flowKey == "" {
		return true
	}
	set, ok := e.flowEmitted[flowKey]
	if !ok {
		if len(e.flowEmitted) >= maxLiveFlowEmitted {
			// Evict all to stay bounded without O(N) scan
			e.flowEmitted = make(map[string]map[string]bool)
		}
		set = make(map[string]bool)
		e.flowEmitted[flowKey] = set
	}
	if set[findingKey] {
		return false
	}
	set[findingKey] = true
	return true
}

func (e *liveEngine) wasFlowEmitted(flowKey, findingKey string) bool {
	if flowKey == "" {
		return false
	}
	if set, ok := e.flowEmitted[flowKey]; ok {
		return set[findingKey]
	}
	return false
}

func (e *liveEngine) emitIOCOnce(m ioc.Match, src, dst string, now time.Time) (alert.Event, bool) {
	key := string(m.Type) + "|" + m.Indicator
	if e.seenIOC[key] {
		return alert.Event{}, false
	}
	if len(e.seenIOC) >= maxLiveFlowEmitted {
		e.seenIOC = make(map[string]bool)
	}
	e.seenIOC[key] = true
	return alert.Event{
		Time: now, Category: "ioc", Severity: "high",
		Name:    string(m.Type) + ":" + m.Indicator,
		Message: "IOC match: " + m.Indicator,
		Src:     src, Dst: dst,
		Fields: map[string]string{"ioc_type": string(m.Type), "indicator": m.Indicator},
	}, true
}

func (e *liveEngine) emitDoHOnce(f *dns.Finding, src, dst string, now time.Time) (alert.Event, bool) {
	key := string(f.Type) + "|" + f.Domain + "|" + dst
	if e.seenDoH[key] {
		return alert.Event{}, false
	}
	if len(e.seenDoH) >= maxLiveFlowEmitted {
		e.seenDoH = make(map[string]bool)
	}
	e.seenDoH[key] = true
	return alert.Event{
		Time: now, Category: "dns", Severity: f.Severity(),
		Name: string(f.Type), Message: f.Reason, Src: src, Dst: dst,
	}, true
}

// inspectStream runs credential, IDS, Suricata, HTTP decoded-body, and TLS
// inspection on a flushed live TCP stream, suppressing findings already emitted
// during immediate per-packet detection on the same flow.
func (e *liveEngine) inspectStream(s *reassembly.ReassembledStream, now time.Time) []alert.Event {
	var events []alert.Event
	fk := dirKey(s.SrcIP, s.SrcPort, s.DstIP, s.DstPort)
	defer delete(e.flowEmitted, fk)

	if len(s.Data) == 0 {
		return events
	}
	// 1. Credentials across reassembled TCP segments (deduped against per-packet)
	for _, f := range e.det.ScanPayload(s.Data) {
		key := "credential|" + string(f.CredentialType)
		if e.wasFlowEmitted(fk, key) {
			continue
		}
		e.markFlowEmitted(fk, key)
		events = append(events, alert.Event{
			Time: now, Category: "credential", Severity: string(f.Severity),
			Name: string(f.CredentialType), Message: "stream credential leak: " + string(f.CredentialType),
			Src: s.SrcIP, Dst: s.DstIP,
			Fields: map[string]string{"src_port": fmt.Sprintf("%d", s.SrcPort), "dst_port": fmt.Sprintf("%d", s.DstPort)},
		})
	}
	// 2. IDS signatures across reassembled TCP segments (deduped against per-packet)
	for _, f := range e.sc.ScanPayload(s.Data) {
		key := "ids|" + f.SignatureName
		if e.wasFlowEmitted(fk, key) {
			continue
		}
		e.markFlowEmitted(fk, key)
		events = append(events, alert.Event{
			Time: now, Category: "ids", Severity: f.Severity,
			Name: f.SignatureName, Message: f.Description, Src: s.SrcIP, Dst: s.DstIP,
			Fields: map[string]string{"src_port": fmt.Sprintf("%d", s.SrcPort), "dst_port": fmt.Sprintf("%d", s.DstPort)},
		})
	}
	// 2b. Full Suricata rules across reassembled TCP segments
	if e.ruleEng != nil {
		meta := &scanner.PacketMeta{
			Proto: "tcp", SrcIP: s.SrcIP, DstIP: s.DstIP,
			SrcPort: s.SrcPort, DstPort: s.DstPort,
		}
		// Flowbits were already applied in packet order by detect(); evaluate the
		// flushed stream read-only so a late flush cannot re-set a cleared bit.
		for _, h := range e.ruleEng.EvaluateWithMeta(s.Data, scanner.FlowBitsKey("tcp", s.SrcIP, s.SrcPort, s.DstIP, s.DstPort), meta) {
			key := "suricata|" + h.Name
			if e.wasFlowEmitted(fk, key) {
				continue
			}
			e.markFlowEmitted(fk, key)
			events = append(events, alert.Event{
				Time: now, Category: "ids", Severity: h.Severity,
				Name: h.Name, Message: fmt.Sprintf("suricata sid:%d %s", h.SID, h.Name),
				Src: s.SrcIP, Dst: s.DstIP,
				Fields: map[string]string{"sid": fmt.Sprintf("%d", h.SID), "src_port": fmt.Sprintf("%d", s.SrcPort), "dst_port": fmt.Sprintf("%d", s.DstPort)},
			})
		}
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
				Fields: map[string]string{"src_port": fmt.Sprintf("%d", s.SrcPort), "dst_port": fmt.Sprintf("%d", s.DstPort)},
			})
		}
		for _, f := range e.sc.ScanPayload(m.Body) {
			events = append(events, alert.Event{
				Time: now, Category: "ids", Severity: f.Severity,
				Name: f.SignatureName, Message: "HTTP decoded body: " + f.Description,
				Src: s.SrcIP, Dst: s.DstIP,
				Fields: map[string]string{"src_port": fmt.Sprintf("%d", s.SrcPort), "dst_port": fmt.Sprintf("%d", s.DstPort)},
			})
		}
	}
	// 4. TLS certificate warnings, DoH SNI, and JA3/JA4 IOC matching
	if tls.IsHandshake(s.Data) {
		if ci, err := tls.ParseCertificate(s.Data); err == nil && len(ci.Warnings) > 0 {
			events = append(events, alert.Event{
				Time: now, Category: "tls_cert", Severity: "medium",
				Name: "tls_cert_warning", Message: strings.Join(ci.Warnings, "; "),
				Src: s.SrcIP, Dst: s.DstIP,
				Fields: map[string]string{"src_port": fmt.Sprintf("%d", s.SrcPort), "dst_port": fmt.Sprintf("%d", s.DstPort)},
			})
		}
		if ch, err := tls.ParseClientHello(s.Data); err == nil {
			if f, ok := dns.CheckDoH(s.DstIP, s.DstPort, ch.SNI); ok {
				if ev, ok := e.emitDoHOnce(f, s.SrcIP, s.DstIP, now); ok {
					events = append(events, ev)
				}
			}
			if e.iocDB != nil {
				if m, ok := e.iocDB.MatchJA3(ch.JA3()); ok {
					if ev, ok := e.emitIOCOnce(m, s.SrcIP, s.DstIP, now); ok {
						events = append(events, ev)
					}
				}
				if m, ok := e.iocDB.MatchJA4(ch.JA4()); ok {
					if ev, ok := e.emitIOCOnce(m, s.SrcIP, s.DstIP, now); ok {
						events = append(events, ev)
					}
				}
			}
		}
	}
	return events
}

// flushDetect drains all remaining buffered TCP streams on shutdown and returns
// findings WITHOUT emitting them (caller may annotate then emitAll).
func (e *liveEngine) flushDetect() []alert.Event {
	now := time.Now()
	var events []alert.Event
	for _, s := range e.re.FlushAll() {
		events = append(events, e.inspectStream(s, now)...)
	}
	return events
}

// flush drains all remaining buffered TCP streams on shutdown and emits any findings.
func (e *liveEngine) flush() []alert.Event {
	events := e.flushDetect()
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
	sp, dp, hasPorts := p.L4Ports()
	flowKey := ""
	if p.TCP != nil && p.IP != nil {
		flowKey = dirKey(src, sp, dst, dp)
	}
	now := time.Now()

	var events []alert.Event

	// IOC IP check
	if e.iocDB != nil && p.IP != nil {
		if m, ok := e.iocDB.MatchIP(src); ok {
			if ev, ok := e.emitIOCOnce(m, src, dst, now); ok {
				events = append(events, ev)
			}
		}
		if m, ok := e.iocDB.MatchIP(dst); ok {
			if ev, ok := e.emitIOCOnce(m, src, dst, now); ok {
				events = append(events, ev)
			}
		}
	}

	for _, f := range e.det.ScanPacket(p) {
		e.markFlowEmitted(flowKey, "credential|"+string(f.CredentialType))
		events = append(events, alert.Event{
			Time: now, Category: "credential", Severity: string(f.Severity),
			Name: string(f.CredentialType), Message: "credential leak: " + string(f.CredentialType),
			Src: src, Dst: dst,
		})
	}
	if len(p.Payload) > 0 {
		for _, f := range e.sc.ScanPayload(p.Payload) {
			e.markFlowEmitted(flowKey, "ids|"+f.SignatureName)
			events = append(events, alert.Event{
				Time: now, Category: "ids", Severity: f.Severity,
				Name: f.SignatureName, Message: f.Description, Src: src, Dst: dst,
			})
		}
		if e.ruleEng != nil {
			protoName := "ip"
			if p.TCP != nil {
				protoName = "tcp"
			} else if p.UDP != nil {
				protoName = "udp"
			} else if p.ICMP != nil {
				protoName = "icmp"
			}
			meta := &scanner.PacketMeta{
				Proto: protoName, SrcIP: src, DstIP: dst,
				SrcPort: sp, DstPort: dp,
			}
			rk := scanner.FlowBitsKey(protoName, src, sp, dst, dp)
			for _, h := range e.ruleEng.ScanWithMeta(p.Payload, rk, meta) {
				e.markFlowEmitted(flowKey, "suricata|"+h.Name)
				events = append(events, alert.Event{
					Time: now, Category: "ids", Severity: h.Severity,
					Name: h.Name, Message: fmt.Sprintf("suricata sid:%d %s", h.SID, h.Name),
					Src: src, Dst: dst,
					Fields: map[string]string{"sid": fmt.Sprintf("%d", h.SID)},
				})
			}
		}
		// TLS ClientHello DoH SNI + JA3/JA4 IOC matching
		if tls.IsHandshake(p.Payload) && p.IP != nil {
			if ch, err := tls.ParseClientHello(p.Payload); err == nil {
				if f, ok := dns.CheckDoH(dst, dp, ch.SNI); ok {
					if ev, ok := e.emitDoHOnce(f, src, dst, now); ok {
						events = append(events, ev)
					}
				}
				if e.iocDB != nil {
					if m, ok := e.iocDB.MatchJA3(ch.JA3()); ok {
						if ev, ok := e.emitIOCOnce(m, src, dst, now); ok {
							events = append(events, ev)
						}
					}
					if m, ok := e.iocDB.MatchJA4(ch.JA4()); ok {
						if ev, ok := e.emitIOCOnce(m, src, dst, now); ok {
							events = append(events, ev)
						}
					}
				}
			}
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
	// DoH by known resolver IP on port 443.
	if hasPorts && dp == 443 && p.IP != nil {
		if f, ok := dns.CheckDoH(dst, dp, ""); ok {
			if ev, ok := e.emitDoHOnce(f, src, dst, now); ok {
				events = append(events, ev)
			}
		}
	}
	// DNS tunneling / DGA + DNS IOC on UDP/TCP 53.
	if hasPorts && (sp == 53 || dp == 53) && len(p.Payload) > 0 {
		payload := p.Payload
		if p.TCP != nil && len(payload) > 2 {
			payload = payload[2:]
		}
		if msg, err := dns.Parse(payload); err == nil {
			for _, f := range e.dnsDet.Inspect(msg) {
				events = append(events, alert.Event{
					Time: now, Category: "dns", Severity: f.Severity(),
					Name: string(f.Type), Message: f.Reason, Src: src, Dst: dst,
				})
			}
			if e.iocDB != nil {
				for _, q := range msg.Questions {
					if m, ok := e.iocDB.MatchDomain(q.Name); ok {
						if ev, ok := e.emitIOCOnce(m, src, dst, now); ok {
							events = append(events, ev)
						}
					}
				}
				for _, ip := range msg.ResolvedIPs() {
					if m, ok := e.iocDB.MatchIP(ip); ok {
						if ev, ok := e.emitIOCOnce(m, src, dst, now); ok {
							events = append(events, ev)
						}
					}
				}
			}
		}
	}
	for _, a := range e.ad.Analyze(p) {
		// Only surface higher-signal anomalies as alerts (skip new_connection noise).
		if a.AnomalyType == anomaly.TypeNewConnection {
			continue
		}
		events = append(events, alert.Event{
			Time: now, Category: "anomaly", Severity: a.Severity(),
			Name: string(a.AnomalyType), Message: a.Description, Src: a.SrcIP, Dst: a.DstIP,
		})
	}

	return string(d.Protocol), events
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
	if alertWebhook != "" {
		u, err := url.Parse(alertWebhook)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, func() {}, fmt.Errorf("invalid --alert-webhook %q (only http/https URLs allowed)", alertWebhook)
		}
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
