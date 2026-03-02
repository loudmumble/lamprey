package cmd

import (
	"fmt"
	"os"

	"github.com/loudmumble/lamprey/internal/capture"
	"github.com/loudmumble/lamprey/internal/detector"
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

		data, err := os.ReadFile(pcapPath)
		if err != nil {
			return fmt.Errorf("read PCAP: %w", err)
		}

		cap := capture.NewPacketCapture()
		packets, err := cap.LoadPcapBytes(data)
		if err != nil {
			return fmt.Errorf("parse PCAP: %w", err)
		}

		det := detector.NewCredentialDetector(detectRedact)
		findings := det.ScanMany(packets)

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
