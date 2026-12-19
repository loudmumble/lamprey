package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/loudmumble/lamprey/pkg/alert"
	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/carve"
	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/filter"
	"github.com/loudmumble/lamprey/pkg/fingerprint"
	"github.com/loudmumble/lamprey/pkg/flow"
	"github.com/loudmumble/lamprey/pkg/geoip"
	"github.com/loudmumble/lamprey/pkg/ioc"
	"github.com/loudmumble/lamprey/pkg/oui"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/store"
	"github.com/loudmumble/lamprey/pkg/target"
	"github.com/loudmumble/lamprey/pkg/tls"
	"github.com/spf13/cobra"
)

var (
	analyzeFormat       string
	analyzeCredentials  bool
	analyzeAnomalies    bool
	analyzeReassemble   bool
	analyzeDNS          bool
	analyzeTLS          bool
	analyzeIDS          bool
	analyzeFlows        bool
	analyzeRulesFile    string
	analyzeIOCFile      string
	analyzeGeoIPFile    string
	analyzeAlertFile    string
	analyzeAlertFormat  string
	analyzeAlertWebhook string
	analyzeAlertDedup   time.Duration
	analyzeCarveDir     string
	analyzeSaveFile     string
	analyzeWorkers      int
	analyzeHTTP         bool
	analyzeRollups      bool
	analyzeML           bool
	analyzeStreamIdle   time.Duration
	analyzeFilter       string
	analyzeLimit        int
	analyzeOutput       string
	analyzeFailOn       string
	analyzeConfig       string
	analyzeThreshold    float64
)

// severityRank orders severities for --fail-on comparisons.
var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

var analyzeCmd = &cobra.Command{
	Use:   "analyze PCAP_FILE",
	Short: "Analyze a PCAP file for protocols, credentials, and anomalies",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		ew := cmd.ErrOrStderr() // status/diagnostics; keeps stdout clean for json/sarif/csv
		pcapPath := args[0]

		// Optional config file seeds defaults for flags not explicitly set.
		if analyzeConfig != "" {
			cfg, err := config.LoadConfig(analyzeConfig)
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("format") && cfg.OutputFormat != "" {
				analyzeFormat = string(cfg.OutputFormat)
			}
			if !cmd.Flags().Changed("credentials") {
				analyzeCredentials = cfg.CredentialScan
			}
			if !cmd.Flags().Changed("threshold") && cfg.AnomalyThreshold > 0 {
				analyzeThreshold = cfg.AnomalyThreshold
			}
			if !cmd.Flags().Changed("limit") && cfg.MaxPacketsSet && cfg.MaxPackets > 0 {
				analyzeLimit = cfg.MaxPackets
			}
			if !cmd.Flags().Changed("filter") && cfg.BPFFilter != "" {
				analyzeFilter = cfg.BPFFilter
			}
		}

		// Validate CLI options upfront before analysis or side effects.
		outputFmt := config.OutputFormat(analyzeFormat)
		if !outputFmt.IsValid() {
			return fmt.Errorf("invalid --format %q (use json, table, csv, yaml, sarif, html)", analyzeFormat)
		}
		var failOnThreshold int
		if analyzeFailOn != "" {
			var ok bool
			failOnThreshold, ok = severityRank[strings.ToLower(analyzeFailOn)]
			if !ok {
				return fmt.Errorf("invalid --fail-on severity %q (use info|low|medium|high|critical)", analyzeFailOn)
			}
		}
		if analyzeAlertFile != "" && !validAlertFormat(analyzeAlertFormat) {
			return fmt.Errorf("invalid --alert-format %q (use jsonl, cef, leef, syslog)", analyzeAlertFormat)
		}

		var flt *filter.Filter
		if analyzeFilter != "" {
			var err error
			flt, err = filter.Compile(analyzeFilter)
			if err != nil {
				return err
			}
		}

		// Load optional IOC, GeoIP, and IDS rules upfront before streaming packets.
		var idsScanner *scanner.Scanner
		if analyzeIDS {
			var err error
			idsScanner, err = buildIDSScanner(analyzeRulesFile)
			if err != nil {
				return err
			}
		}
		var iocDB *ioc.DB
		if analyzeIOCFile != "" {
			iocData, err := os.ReadFile(analyzeIOCFile)
			if err != nil {
				return fmt.Errorf("read IOC file: %w", err)
			}
			iocDB = ioc.New()
			iocDB.Load(iocData)
		}
		var geoDB *geoip.DB
		if analyzeGeoIPFile != "" {
			geoData, err := os.ReadFile(analyzeGeoIPFile)
			if err != nil {
				return fmt.Errorf("read GeoIP file: %w", err)
			}
			geoDB = geoip.New()
			if err := geoDB.Load(geoData); err != nil {
				return err
			}
		}

		// Streaming single-pass accumulators (processed in bounded chunks of 4096
		// packets so multi-GB PCAPs never retain the full packet slice in RAM).
		const chunkSize = 4096
		diss := dissector.NewProtocolDissector(true)
		needStreams := analyzeReassemble || analyzeTLS || analyzeIDS || analyzeHTTP || analyzeCarveDir != ""
		var re *reassembly.StreamReassembler
		if needStreams {
			re = reassembly.New()
			re.KeepEvicted = true // flushed every chunk below
		}
		var det *detector.CredentialDetector
		if analyzeCredentials {
			det = detector.NewCredentialDetector(true)
		}
		var ad *anomaly.AnomalyDetector
		if analyzeAnomalies {
			ad = anomaly.NewAnomalyDetector(analyzeThreshold)
		}
		var dnsDet *dns.Detector
		if analyzeDNS {
			dnsDet = dns.NewDetector()
		}
		var flowTr *flow.Tracker
		if analyzeFlows || analyzeML {
			flowTr = flow.NewTracker()
		}
		ti := target.NewTargetIdentifier()

		var (
			dissectedPackets int
			dissProtoCounts  = map[string]int{}
			credItems        []reporter.SummaryItem
			anomalyItems     []reporter.SummaryItem
			dnsItems         []reporter.SummaryItem
			idsItems         []reporter.SummaryItem
			iocItems         []reporter.SummaryItem
			tlsItems         []reporter.SummaryItem
		)
		seenIOC := map[string]bool{}
		addIOC := func(m ioc.Match) {
			key := string(m.Type) + "|" + m.Indicator
			if !seenIOC[key] {
				seenIOC[key] = true
				iocItems = append(iocItems, m)
			}
		}
		seenDoH := map[string]bool{}
		addDoH := func(f *dns.Finding) {
			key := string(f.Type) + "|" + f.Domain
			if !seenDoH[key] {
				seenDoH[key] = true
				dnsItems = append(dnsItems, f)
			}
		}
		seenTLS := map[string]bool{}
		addTLS := func(ch *tls.ClientHello, src, dst string, dstPort int) {
			fp := fingerprintFrom(ch, src, dst)
			key := src + "|" + dst + "|" + fp.JA3
			if seenTLS[key] {
				return
			}
			seenTLS[key] = true
			tlsItems = append(tlsItems, fp)
			if analyzeDNS {
				if f, ok := dns.CheckDoH(dst, dstPort, ch.SNI); ok {
					addDoH(f)
				}
			}
		}
		type enrichAcc struct {
			mac string
			fp  *fingerprint.Result
		}
		enrichByIP := map[string]*enrichAcc{}
		var enrichOrder []string
		ensureEnrich := func(ip string) *enrichAcc {
			a, ok := enrichByIP[ip]
			if !ok {
				a = &enrichAcc{}
				enrichByIP[ip] = a
				enrichOrder = append(enrichOrder, ip)
			}
			return a
		}
		talkerBytes := map[string]int{}
		portCounts := map[int]int{}
		protoCounts := map[string]int{}

		totalPackets := 0
		var firstTS, lastTS float64

		// Stream-level analysis runs on each reassembled TCP stream as soon as
		// it goes idle (by capture time), so only active streams are buffered.
		var (
			tlsCertItems []reporter.SummaryItem
			httpItems    []reporter.SummaryItem
			carved       []carve.File
			carvedBytes  int
			httpDet      *detector.CredentialDetector
		)
		if analyzeHTTP && analyzeCredentials {
			httpDet = detector.NewCredentialDetector(true)
		}
		handleStreams := func(streams []*reassembly.ReassembledStream) {
			if len(streams) == 0 {
				return
			}
			if det != nil && analyzeReassemble {
				for _, s := range streams {
					for _, f := range det.ScanPayload(s.Data) {
						f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
						f.SrcPort, f.DstPort = s.SrcPort, s.DstPort
						credItems = append(credItems, f)
					}
				}
			}
			if analyzeTLS {
				for _, s := range streams {
					if tls.IsHandshake(s.Data) {
						if ch, err := tls.ParseClientHello(s.Data); err == nil {
							addTLS(ch, s.SrcIP, s.DstIP, s.DstPort)
						}
					}
				}
			}
			if idsScanner != nil {
				for _, s := range streams {
					for _, f := range idsScanner.ScanPayload(s.Data) {
						f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
						ff := f
						idsItems = append(idsItems, &ff)
					}
				}
			}
			if analyzeTLS {
				tlsCertItems = append(tlsCertItems, collectTLSCerts(streams)...)
			}
			if analyzeHTTP {
				txns, hcreds, hids := collectHTTP(streams, httpDet, idsScanner)
				httpItems = append(httpItems, txns...)
				credItems = append(credItems, hcreds...)
				idsItems = append(idsItems, hids...)
			}
			if analyzeCarveDir != "" {
				for _, s := range streams {
					for _, f := range carve.CarveHTTP(s.Data, 0) {
						if len(carved) >= carve.DefaultMaxTotalFiles || carvedBytes+len(f.Data) > carve.DefaultMaxTotalBytes {
							continue
						}
						carved = append(carved, f)
						carvedBytes += len(f.Data)
					}
				}
			}
		}

		processChunk := func(chunk []*capture.ParsedPacket) {
			if len(chunk) == 0 {
				return
			}
			var dissResults []*dissector.DissectionResult
			if analyzeWorkers > 1 {
				dissResults = diss.DissectManyConcurrent(chunk, analyzeWorkers)
			} else {
				dissResults = diss.DissectMany(chunk)
			}
			for i, d := range dissResults {
				// Only the protocol breakdown is reported, so count instead of
				// retaining one summary map per packet (memory stays flat).
				dissectedPackets++
				proto := string(d.Protocol)
				dissProtoCounts[proto]++
				if analyzeRollups && proto != "" {
					protoCounts[proto]++
				}
				p := chunk[i]
				if re != nil {
					re.AddPacket(p)
				}
				if det != nil {
					if !analyzeReassemble || p.TCP == nil {
						for _, f := range det.ScanPacket(p) {
							credItems = append(credItems, f)
						}
					}
				}
				if ad != nil {
					for _, a := range ad.Analyze(p) {
						anomalyItems = append(anomalyItems, a)
					}
				}
				if flowTr != nil {
					flowTr.Add(p)
				}
				ti.Process(p)

				// Per-packet DNS, DoH-by-IP, TLS fallback, non-TCP IDS, IOC, enrichment, rollups.
				if p.IP != nil {
					ea := ensureEnrich(p.IP.SrcIP)
					if p.Ethernet != nil && ea.mac == "" {
						ea.mac = p.Ethernet.SrcMAC
					}
					if p.TCP != nil && ea.fp == nil {
						if fp := fingerprint.FromSYN(p.TCP, p.IP.TTL); fp != nil {
							ea.fp = fp
						}
					}
					if analyzeRollups {
						talkerBytes[p.IP.SrcIP] += len(p.RawData)
					}
					if iocDB != nil {
						if m, ok := iocDB.MatchIP(p.IP.SrcIP); ok {
							addIOC(m)
						}
						if m, ok := iocDB.MatchIP(p.IP.DstIP); ok {
							addIOC(m)
						}
					}
				}
				if sp, dp, ok := p.L4Ports(); ok {
					if analyzeRollups && dp > 0 {
						portCounts[dp]++
					}
					if analyzeDNS && dp == 443 && p.IP != nil {
						if f, ok := dns.CheckDoH(p.IP.DstIP, dp, ""); ok {
							addDoH(f)
						}
					}
					if (sp == 53 || dp == 53) && len(p.Payload) > 0 && (dnsDet != nil || iocDB != nil) {
						payload := p.Payload
						if p.TCP != nil && len(payload) > 2 {
							payload = payload[2:]
						}
						if msg, err := dns.Parse(payload); err == nil {
							if dnsDet != nil {
								for _, f := range dnsDet.Inspect(msg) {
									dnsItems = append(dnsItems, f)
								}
							}
							if iocDB != nil {
								for _, q := range msg.Questions {
									if m, ok := iocDB.MatchDomain(q.Name); ok {
										addIOC(m)
									}
								}
								for _, ip := range msg.ResolvedIPs() {
									if m, ok := iocDB.MatchIP(ip); ok {
										addIOC(m)
									}
								}
							}
						}
					}
				}
				if analyzeTLS && len(p.Payload) > 0 && tls.IsHandshake(p.Payload) && p.IP != nil {
					if ch, err := tls.ParseClientHello(p.Payload); err == nil {
						_, dp, _ := p.L4Ports()
						addTLS(ch, p.IP.SrcIP, p.IP.DstIP, dp)
					}
				}
				if idsScanner != nil && p.TCP == nil && len(p.Payload) > 0 {
					for _, f := range idsScanner.ScanPayload(p.Payload) {
						if p.IP != nil {
							f.SrcIP, f.DstIP = p.IP.SrcIP, p.IP.DstIP
						}
						ff := f
						idsItems = append(idsItems, &ff)
					}
				}
			}
			if re != nil {
				if analyzeStreamIdle > 0 {
					handleStreams(re.FlushIdle(chunk[len(chunk)-1].Timestamp, analyzeStreamIdle.Seconds()))
				} else {
					handleStreams(re.TakeEvicted())
				}
			}
		}

		cap := capture.NewPacketCapture()
		fPcap, err := os.Open(pcapPath)
		if err != nil {
			return fmt.Errorf("read PCAP: %w", err)
		}
		defer fPcap.Close()

		chunk := make([]*capture.ParsedPacket, 0, chunkSize)
		errLimitReached := fmt.Errorf("limit reached")
		err = cap.StreamPackets(fPcap, func(p *capture.ParsedPacket) error {
			if flt != nil && !flt.Match(p) {
				return nil
			}
			if totalPackets == 0 {
				firstTS = p.Timestamp
			}
			lastTS = p.Timestamp
			totalPackets++
			chunk = append(chunk, p)
			if len(chunk) >= chunkSize {
				processChunk(chunk)
				chunk = chunk[:0]
			}
			if analyzeLimit > 0 && totalPackets >= analyzeLimit {
				return errLimitReached
			}
			return nil
		})
		if err != nil && err != errLimitReached {
			return fmt.Errorf("parse PCAP: %w", err)
		}
		processChunk(chunk)
		chunk = nil

		fmt.Fprintf(ew, "Loaded %d packets from %s\n", totalPackets, pcapPath)

		if re != nil {
			handleStreams(re.FlushAll())
			if n := re.Dropped(); n > 0 {
				fmt.Fprintf(ew, "Warning: %d TCP stream(s) were dropped by the reassembly limit and not analysed at stream level\n", n)
			}
		}

		// Match TLS JA3/JA4 fingerprints against IOC feed.
		if iocDB != nil {
			for _, tiItem := range tlsItems {
				s := tiItem.Summary()
				if ja3, ok := s["ja3"].(string); ok && ja3 != "" {
					if m, ok := iocDB.MatchJA3(ja3); ok {
						addIOC(m)
					}
				}
				if ja4, ok := s["ja4"].(string); ok && ja4 != "" {
					if m, ok := iocDB.MatchJA4(ja4); ok {
						addIOC(m)
					}
				}
			}
		}

		// Flows & ML anomalies (reuse already-built flow tracker)
		var flowItems []reporter.SummaryItem
		var mlItems []reporter.SummaryItem
		if flowTr != nil {
			allFlows := flowTr.Flows()
			if analyzeFlows {
				for _, f := range allFlows {
					flowItems = append(flowItems, f)
				}
			}
			if analyzeML {
				mlItems = collectMLAnomaliesFromFlows(allFlows, 10)
			}
		}

		// Host enrichment summary
		var enrichItems []reporter.SummaryItem
		for _, ip := range enrichOrder {
			a := enrichByIP[ip]
			e := hostEnrichment{IP: ip, MAC: a.mac}
			if a.mac != "" {
				e.Vendor = oui.Describe(a.mac)
			}
			if a.fp != nil {
				e.OS = a.fp.OS
				e.OSConfidence = a.fp.Confidence
			}
			if geoDB != nil {
				if loc, ok := geoDB.Lookup(ip); ok {
					e.Country = loc.Country
					e.ASN = loc.ASN
				}
			}
			enrichItems = append(enrichItems, e)
		}

		// Top-N rollups
		var rollupItems []reporter.SummaryItem
		if analyzeRollups {
			for _, kv := range topIntByString(talkerBytes, 5) {
				rollupItems = append(rollupItems, rollup{map[string]interface{}{"metric": "top_talker", "key": kv.k, "value": kv.v}})
			}
			for _, kv := range topIntByInt(portCounts, 5) {
				rollupItems = append(rollupItems, rollup{map[string]interface{}{"metric": "top_dst_port", "key": kv.k, "value": kv.v}})
			}
			for _, kv := range topIntByString(protoCounts, 5) {
				rollupItems = append(rollupItems, rollup{map[string]interface{}{"metric": "top_protocol", "key": kv.k, "value": kv.v}})
			}
		}

		hosts := ti.GetAllHosts()
		var hostItems []reporter.SummaryItem
		for _, h := range hosts {
			hostItems = append(hostItems, h)
		}

		// Build and render report
		rep := reporter.NewTrafficReporter(outputFmt)
		duration := 0.0
		if totalPackets > 1 {
			duration = lastTS - firstTS
		}

		report := rep.BuildReport(reporter.BuildReportOpts{
			ProtocolCounts:   dissProtoCounts,
			DissectedPackets: dissectedPackets,
			Credentials:      credItems,
			Anomalies:        anomalyItems,
			DNSThreats:       dnsItems,
			TLSInfo:          tlsItems,
			Signatures:       idsItems,
			Flows:            flowItems,
			IOCMatches:       iocItems,
			Enrichment:       enrichItems,
			HTTPTxns:         httpItems,
			TLSCerts:         tlsCertItems,
			Rollups:          rollupItems,
			MLAnomalies:      mlItems,
			Hosts:            hostItems,
			PacketCount:      totalPackets,
			Duration:         duration,
		})
		rendered := rep.Render(report)
		if analyzeOutput != "" {
			if err := os.WriteFile(analyzeOutput, []byte(rendered+"\n"), 0o600); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
			fmt.Fprintf(ew, "Wrote report to %s\n", analyzeOutput)
		} else {
			fmt.Fprintln(w, rendered)
		}

		// Optional: emit findings as alerts (file and/or webhook) with optional dedup & retries.
		events := alertsFromReport(report)
		if (analyzeAlertFile != "" || analyzeAlertWebhook != "") && len(events) > 0 {
			sinks, cleanup, err := buildAlertSinksWithDedup(analyzeAlertFile, analyzeAlertFormat, analyzeAlertWebhook, analyzeAlertDedup)
			if err != nil {
				return err
			}
			for _, sink := range sinks {
				if err := alert.EmitAll(sink, events); err != nil {
					cleanup()
					return err
				}
			}
			cleanup()
			if analyzeAlertFile != "" {
				fmt.Fprintf(ew, "Wrote %d alert(s) to %s (%s)\n", len(events), analyzeAlertFile, analyzeAlertFormat)
			}
			if analyzeAlertWebhook != "" {
				fmt.Fprintf(ew, "Posted %d alert(s) to webhook\n", len(events))
			}
		}

		// Optional: carve HTTP artifacts from reassembled streams.
		if analyzeCarveDir != "" {
			paths, err := carve.WriteFiles(analyzeCarveDir, carved)
			if err != nil {
				return fmt.Errorf("carve: %w", err)
			}
			fmt.Fprintf(ew, "Carved %d artifact(s) into %s\n", len(paths), analyzeCarveDir)
		}

		// Optional: persist an enriched session snapshot (for `lamprey history diff`).
		if analyzeSaveFile != "" {
			st := store.Open(analyzeSaveFile)
			rec := store.Record{
				Kind:    "analysis",
				Source:  pcapPath,
				Payload: buildSessionPayload(totalPackets, len(events), len(report.Sections), hosts, tlsItems),
			}
			if err := st.Append(rec); err != nil {
				return fmt.Errorf("save: %w", err)
			}
			fmt.Fprintf(ew, "Saved session record to %s\n", analyzeSaveFile)
		}

		// Optional: non-zero exit if any finding meets/exceeds a severity (CI gate).
		if analyzeFailOn != "" {
			if count := countAtOrAbove(report, failOnThreshold); count > 0 {
				return fmt.Errorf("%d finding(s) at or above severity %q", count, analyzeFailOn)
			}
		}
		return nil
	},
}

// countAtOrAbove counts report findings whose severity rank >= threshold.
func countAtOrAbove(report *reporter.TrafficReport, threshold int) int {
	count := 0
	for _, s := range report.Sections {
		for _, row := range s.Data {
			if sev, ok := row["severity"].(string); ok {
				if r, ok := severityRank[strings.ToLower(sev)]; ok && r >= threshold {
					count++
				}
			}
		}
	}
	return count
}

// buildIDSScanner returns a scanner with built-in signatures plus any rules
// from rulesFile (parser chosen by extension).
func buildIDSScanner(rulesFile string) (*scanner.Scanner, error) {
	sc := scanner.NewScanner().WithDefaults()
	if rulesFile != "" {
		data, err := os.ReadFile(rulesFile)
		if err != nil {
			return nil, fmt.Errorf("read rules file: %w", err)
		}
		if _, err := loadRulesByExt(sc, rulesFile, data); err != nil {
			return nil, err
		}
	}
	return sc, nil
}

// loadRulesByExt loads IDS rules into sc, choosing the parser by file extension:
// .json -> JSON, .rules/.suricata -> Suricata subset, otherwise YAML.
func loadRulesByExt(sc *scanner.Scanner, path string, data []byte) (int, error) {
	return sc.LoadRulesAuto(path, data)
}

func init() {
	analyzeCmd.Flags().StringVar(&analyzeFormat, "format", "json", "Output format (json, table, csv, yaml, sarif, html)")
	analyzeCmd.Flags().BoolVar(&analyzeCredentials, "credentials", true, "Scan for credentials")
	analyzeCmd.Flags().BoolVar(&analyzeAnomalies, "anomalies", true, "Detect anomalies")
	analyzeCmd.Flags().BoolVar(&analyzeReassemble, "reassemble", false, "Reassemble TCP streams before credential scanning (catches secrets split across packets)")
	analyzeCmd.Flags().BoolVar(&analyzeDNS, "dns", true, "Detect DNS tunneling / DGA domains")
	analyzeCmd.Flags().BoolVar(&analyzeTLS, "tls", true, "Fingerprint TLS handshakes (SNI, JA3, JA4)")
	analyzeCmd.Flags().BoolVar(&analyzeIDS, "ids", true, "Scan payloads with the IDS signature engine")
	analyzeCmd.Flags().StringVar(&analyzeRulesFile, "rules", "", "Additional IDS rules file (.yaml/.json/.rules)")
	analyzeCmd.Flags().BoolVar(&analyzeFlows, "flows", true, "Build bidirectional flow/conversation records")
	analyzeCmd.Flags().StringVar(&analyzeIOCFile, "ioc", "", "Local IOC feed file (IPs/domains/hashes) to match")
	analyzeCmd.Flags().StringVar(&analyzeGeoIPFile, "geoip", "", "GeoIP database (MaxMind .mmdb or CSV CIDR,country[,asn]) for host enrichment")
	analyzeCmd.Flags().StringVar(&analyzeAlertFile, "alert-file", "", "Append findings as alerts to a file")
	analyzeCmd.Flags().StringVar(&analyzeAlertFormat, "alert-format", "jsonl", "Alert format: jsonl, cef, leef, syslog")
	analyzeCmd.Flags().StringVar(&analyzeAlertWebhook, "alert-webhook", "", "POST findings as JSON to this webhook URL")
	analyzeCmd.Flags().DurationVar(&analyzeAlertDedup, "alert-dedup", 0, "Suppress duplicate alerts within this window (0 = disable)")
	analyzeCmd.Flags().StringVar(&analyzeCarveDir, "carve", "", "Extract HTTP artifacts into this directory (opt-in)")
	analyzeCmd.Flags().StringVar(&analyzeSaveFile, "save", "", "Append a session record to a JSONL store")
	analyzeCmd.Flags().IntVar(&analyzeWorkers, "workers", 1, "Concurrent dissection workers (>1 enables the parallel pipeline)")
	analyzeCmd.Flags().BoolVar(&analyzeHTTP, "http", true, "Extract HTTP transactions and scan decoded (chunked/gzip) bodies")
	analyzeCmd.Flags().BoolVar(&analyzeRollups, "rollups", true, "Include top-N talkers/ports/protocols summary")
	analyzeCmd.Flags().DurationVar(&analyzeStreamIdle, "stream-idle", 2*time.Minute, "Analyse a TCP stream once it has been silent this long (capture time). Bounds memory; a signature split across a longer silence is missed. 0 keeps every stream until the end of the file")
	analyzeCmd.Flags().BoolVar(&analyzeML, "ml", false, "Experimental: score flows with an Isolation Forest (unreliable on small captures)")
	analyzeCmd.Flags().StringVar(&analyzeFilter, "filter", "", "Pre-filter packets (e.g. \"tcp and port 443\")")
	analyzeCmd.Flags().IntVar(&analyzeLimit, "limit", 0, "Analyze only the first N packets (0 = all)")
	analyzeCmd.Flags().StringVarP(&analyzeOutput, "output", "o", "", "Write the report to a file instead of stdout")
	analyzeCmd.Flags().StringVar(&analyzeFailOn, "fail-on", "", "Exit non-zero if any finding is >= this severity (info|low|medium|high|critical)")
	analyzeCmd.Flags().StringVar(&analyzeConfig, "config", "", "YAML config file seeding defaults for unset flags")
	analyzeCmd.Flags().Float64Var(&analyzeThreshold, "threshold", 2.0, "Anomaly detection standard-deviation threshold")
	// Don't dump usage when --fail-on intentionally returns a non-zero gate error.
	analyzeCmd.SilenceUsage = true
	rootCmd.AddCommand(analyzeCmd)
}
