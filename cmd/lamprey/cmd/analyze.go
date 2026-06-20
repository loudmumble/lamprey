package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/loudmumble/lamprey/pkg/alert"
	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/geoip"
	"github.com/loudmumble/lamprey/pkg/ioc"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/store"
	"github.com/loudmumble/lamprey/pkg/target"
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
	analyzeCarveDir     string
	analyzeSaveFile     string
	analyzeWorkers      int
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze PCAP_FILE",
	Short: "Analyze a PCAP file for protocols, credentials, and anomalies",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		ew := cmd.ErrOrStderr() // status/diagnostics; keeps stdout clean for json/sarif/csv
		pcapPath := args[0]

		data, err := os.ReadFile(pcapPath)
		if err != nil {
			return fmt.Errorf("read PCAP: %w", err)
		}

		cap := capture.NewPacketCapture()
		packets, err := cap.LoadPcapBytes(data)
		if err != nil {
			return fmt.Errorf("parse PCAP: %w", err)
		}

		fmt.Fprintf(ew, "Loaded %d packets from %s\n", len(packets), pcapPath)

		// Protocol dissection (concurrent when a worker count > 1 is given)
		diss := dissector.NewProtocolDissector(true)
		var dissResults []*dissector.DissectionResult
		if analyzeWorkers > 1 {
			dissResults = diss.DissectManyConcurrent(packets, analyzeWorkers)
		} else {
			dissResults = diss.DissectMany(packets)
		}
		dissections := make([]map[string]interface{}, len(dissResults))
		for i, d := range dissResults {
			dissections[i] = d.Summary()
		}

		// Build reassembled TCP streams once if any stream-based analysis needs them.
		var streams []*reassembly.ReassembledStream
		if analyzeReassemble || analyzeTLS || analyzeIDS {
			re := reassembly.New()
			re.AddMany(packets)
			streams = re.Streams()
		}

		// Credential detection. With --reassemble, TCP streams are reconstructed
		// first so credentials split across segment boundaries are caught; UDP is
		// still scanned per-packet.
		var credItems []reporter.SummaryItem
		if analyzeCredentials {
			det := detector.NewCredentialDetector(true)
			if analyzeReassemble {
				for _, s := range streams {
					for _, f := range det.ScanPayload(s.Data) {
						f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
						f.SrcPort, f.DstPort = s.SrcPort, s.DstPort
						credItems = append(credItems, f)
					}
				}
				for _, p := range packets {
					if p.UDP != nil {
						for _, f := range det.ScanPacket(p) {
							credItems = append(credItems, f)
						}
					}
				}
			} else {
				for _, f := range det.ScanMany(packets) {
					credItems = append(credItems, f)
				}
			}
		}

		// Anomaly detection
		var anomalyItems []reporter.SummaryItem
		if analyzeAnomalies {
			ad := anomaly.NewAnomalyDetector(2.0)
			findings := ad.AnalyzeMany(packets)
			for _, a := range findings {
				anomalyItems = append(anomalyItems, a)
			}
		}

		// DNS tunneling / DGA detection
		var dnsItems []reporter.SummaryItem
		if analyzeDNS {
			dnsItems = collectDNSThreats(packets)
		}

		// TLS fingerprinting (SNI, JA3, JA4)
		var tlsItems []reporter.SummaryItem
		if analyzeTLS {
			tlsItems = collectTLS(packets, streams)
		}

		// IDS signature scanning
		var idsItems []reporter.SummaryItem
		if analyzeIDS {
			sc := scanner.NewScanner().WithDefaults()
			if analyzeRulesFile != "" {
				rulesData, err := os.ReadFile(analyzeRulesFile)
				if err != nil {
					return fmt.Errorf("read rules file: %w", err)
				}
				if _, err := loadRulesByExt(sc, analyzeRulesFile, rulesData); err != nil {
					return err
				}
			}
			idsItems = collectIDS(sc, packets, streams)
		}

		// Flow / conversation accounting
		var flowItems []reporter.SummaryItem
		if analyzeFlows {
			flowItems = collectFlows(packets)
		}

		// IOC matching (optional local feed)
		var iocItems []reporter.SummaryItem
		if analyzeIOCFile != "" {
			iocData, err := os.ReadFile(analyzeIOCFile)
			if err != nil {
				return fmt.Errorf("read IOC file: %w", err)
			}
			db := ioc.New()
			db.Load(iocData)
			iocItems = collectIOC(db, packets)
		}

		// Host enrichment: OUI vendor, GeoIP (optional), passive OS fingerprint
		var geoDB *geoip.DB
		if analyzeGeoIPFile != "" {
			geoData, err := os.ReadFile(analyzeGeoIPFile)
			if err != nil {
				return fmt.Errorf("read GeoIP file: %w", err)
			}
			geoDB = geoip.New()
			if _, err := geoDB.LoadCSV(geoData); err != nil {
				return err
			}
		}
		enrichItems := collectEnrichment(packets, geoDB)

		// Target identification
		ti := target.NewTargetIdentifier()
		ti.ProcessMany(packets)
		hosts := ti.GetAllHosts()
		var hostItems []reporter.SummaryItem
		for _, h := range hosts {
			hostItems = append(hostItems, h)
		}

		// Build and render report
		outputFmt := config.OutputFormat(analyzeFormat)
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
			Signatures:  idsItems,
			Flows:       flowItems,
			IOCMatches:  iocItems,
			Enrichment:  enrichItems,
			Hosts:       hostItems,
			PacketCount: len(packets),
			Duration:    duration,
		})
		fmt.Fprintln(w, rep.Render(report))

		// Optional: emit findings as alerts (file and/or webhook).
		events := alertsFromReport(report)
		if analyzeAlertFile != "" && len(events) > 0 {
			f, err := os.OpenFile(analyzeAlertFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				return fmt.Errorf("open alert file: %w", err)
			}
			defer f.Close()
			if err := alert.EmitAll(&alert.WriterSink{W: f, Format: analyzeAlertFormat}, events); err != nil {
				return err
			}
			fmt.Fprintf(ew, "Wrote %d alert(s) to %s (%s)\n", len(events), analyzeAlertFile, analyzeAlertFormat)
		}
		if analyzeAlertWebhook != "" && len(events) > 0 {
			if err := alert.EmitAll(alert.NewWebhookSink(analyzeAlertWebhook), events); err != nil {
				return fmt.Errorf("webhook: %w", err)
			}
			fmt.Fprintf(ew, "Posted %d alert(s) to webhook\n", len(events))
		}

		// Optional: carve HTTP artifacts from reassembled streams.
		if analyzeCarveDir != "" {
			if streams == nil {
				re := reassembly.New()
				re.AddMany(packets)
				streams = re.Streams()
			}
			paths, err := carveFromStreams(streams, analyzeCarveDir)
			if err != nil {
				return fmt.Errorf("carve: %w", err)
			}
			fmt.Fprintf(ew, "Carved %d artifact(s) into %s\n", len(paths), analyzeCarveDir)
		}

		// Optional: persist a session record.
		if analyzeSaveFile != "" {
			st := store.Open(analyzeSaveFile)
			rec := store.Record{Kind: "analysis", Source: pcapPath, Payload: map[string]interface{}{
				"packets": len(packets), "findings": len(events), "sections": len(report.Sections),
			}}
			if err := st.Append(rec); err != nil {
				return fmt.Errorf("save: %w", err)
			}
			fmt.Fprintf(ew, "Saved session record to %s\n", analyzeSaveFile)
		}
		return nil
	},
}

// loadRulesByExt loads IDS rules into sc, choosing the parser by file extension:
// .json -> JSON, .rules/.suricata -> Suricata subset, otherwise YAML.
func loadRulesByExt(sc *scanner.Scanner, path string, data []byte) (int, error) {
	switch {
	case strings.HasSuffix(path, ".json"):
		return sc.LoadRulesJSON(data)
	case strings.HasSuffix(path, ".rules"), strings.HasSuffix(path, ".suricata"):
		return sc.LoadSuricataRules(data)
	default:
		return sc.LoadRulesYAML(data)
	}
}

func init() {
	analyzeCmd.Flags().StringVar(&analyzeFormat, "format", "json", "Output format (json, table, csv, yaml)")
	analyzeCmd.Flags().BoolVar(&analyzeCredentials, "credentials", true, "Scan for credentials")
	analyzeCmd.Flags().BoolVar(&analyzeAnomalies, "anomalies", true, "Detect anomalies")
	analyzeCmd.Flags().BoolVar(&analyzeReassemble, "reassemble", false, "Reassemble TCP streams before credential scanning (catches secrets split across packets)")
	analyzeCmd.Flags().BoolVar(&analyzeDNS, "dns", true, "Detect DNS tunneling / DGA domains")
	analyzeCmd.Flags().BoolVar(&analyzeTLS, "tls", true, "Fingerprint TLS handshakes (SNI, JA3, JA4)")
	analyzeCmd.Flags().BoolVar(&analyzeIDS, "ids", true, "Scan payloads with the IDS signature engine")
	analyzeCmd.Flags().StringVar(&analyzeRulesFile, "rules", "", "Additional IDS rules file (.yaml/.json/.rules)")
	analyzeCmd.Flags().BoolVar(&analyzeFlows, "flows", true, "Build bidirectional flow/conversation records")
	analyzeCmd.Flags().StringVar(&analyzeIOCFile, "ioc", "", "Local IOC feed file (IPs/domains/hashes) to match")
	analyzeCmd.Flags().StringVar(&analyzeGeoIPFile, "geoip", "", "GeoIP CSV (CIDR,country[,asn]) for host enrichment")
	analyzeCmd.Flags().StringVar(&analyzeAlertFile, "alert-file", "", "Append findings as alerts to a file")
	analyzeCmd.Flags().StringVar(&analyzeAlertFormat, "alert-format", "jsonl", "Alert format: jsonl, cef, leef, syslog")
	analyzeCmd.Flags().StringVar(&analyzeAlertWebhook, "alert-webhook", "", "POST findings as JSON to this webhook URL")
	analyzeCmd.Flags().StringVar(&analyzeCarveDir, "carve", "", "Extract HTTP artifacts into this directory (opt-in)")
	analyzeCmd.Flags().StringVar(&analyzeSaveFile, "save", "", "Append a session record to a JSONL store")
	analyzeCmd.Flags().IntVar(&analyzeWorkers, "workers", 1, "Concurrent dissection workers (>1 enables the parallel pipeline)")
	rootCmd.AddCommand(analyzeCmd)
}
