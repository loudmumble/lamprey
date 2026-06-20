package cmd

import (
	"fmt"
	"os"

	"github.com/loudmumble/lamprey/pkg/anomaly"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/target"
	"github.com/spf13/cobra"
)

var (
	analyzeFormat      string
	analyzeCredentials bool
	analyzeAnomalies   bool
	analyzeReassemble  bool
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze PCAP_FILE",
	Short: "Analyze a PCAP file for protocols, credentials, and anomalies",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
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

		fmt.Fprintf(w, "Loaded %d packets from %s\n", len(packets), pcapPath)

		// Protocol dissection
		diss := dissector.NewProtocolDissector(true)
		dissResults := diss.DissectMany(packets)
		dissections := make([]map[string]interface{}, len(dissResults))
		for i, d := range dissResults {
			dissections[i] = d.Summary()
		}

		// Credential detection. With --reassemble, TCP streams are reconstructed
		// first so credentials split across segment boundaries are caught; UDP is
		// still scanned per-packet.
		var credItems []reporter.SummaryItem
		if analyzeCredentials {
			det := detector.NewCredentialDetector(true)
			if analyzeReassemble {
				re := reassembly.New()
				re.AddMany(packets)
				for _, s := range re.Streams() {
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
			Hosts:       hostItems,
			PacketCount: len(packets),
			Duration:    duration,
		})
		fmt.Fprintln(w, rep.Render(report))
		return nil
	},
}

func init() {
	analyzeCmd.Flags().StringVar(&analyzeFormat, "format", "json", "Output format (json, table, csv, yaml)")
	analyzeCmd.Flags().BoolVar(&analyzeCredentials, "credentials", true, "Scan for credentials")
	analyzeCmd.Flags().BoolVar(&analyzeAnomalies, "anomalies", true, "Detect anomalies")
	analyzeCmd.Flags().BoolVar(&analyzeReassemble, "reassemble", false, "Reassemble TCP streams before credential scanning (catches secrets split across packets)")
	rootCmd.AddCommand(analyzeCmd)
}
