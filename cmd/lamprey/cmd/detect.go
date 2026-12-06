package cmd

import (
	"fmt"
	"os"

	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/spf13/cobra"
)

var detectRedact bool

var detectCmd = &cobra.Command{
	Use:   "detect PCAP_FILE",
	Short: "Scan a PCAP file specifically for credential leaks",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		pcapPath := args[0]

		f, err := os.Open(pcapPath)
		if err != nil {
			return fmt.Errorf("read PCAP: %w", err)
		}
		defer f.Close()

		cap := capture.NewPacketCapture()
		det := detector.NewCredentialDetector(detectRedact)
		var findings []*detector.CredentialFinding
		if err := cap.StreamPackets(f, func(p *capture.ParsedPacket) error {
			findings = append(findings, det.ScanPacket(p)...)
			return nil
		}); err != nil {
			return fmt.Errorf("parse PCAP: %w", err)
		}

		if len(findings) == 0 {
			fmt.Fprintln(w, "No credentials detected.")
			return nil
		}

		fmt.Fprintf(w, "Found %d credential(s):\n", len(findings))
		for _, f := range findings {
			s := f.Summary()
			fmt.Fprintf(w, "  [%s] %s: %s (%v -> %v)\n", s["severity"], s["type"], s["value_hint"], s["src"], s["dst"])
		}
		return nil
	},
}

func init() {
	detectCmd.Flags().BoolVar(&detectRedact, "redact", true, "Redact matched credential values")
	rootCmd.AddCommand(detectCmd)
}
