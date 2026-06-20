package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/spf13/cobra"
)

var (
	scanRulesFile string
	scanNoDefault bool
)

var scanCmd = &cobra.Command{
	Use:   "scan PCAP_FILE",
	Short: "Run the IDS signature engine over a PCAP file",
	Long: "Scans reassembled TCP streams and UDP payloads with the multi-pattern " +
		"IDS engine. Uses built-in signatures plus any rules supplied with --rules " +
		"(.yaml/.json/.rules).",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		data, err := os.ReadFile(args[0])
		if err != nil {
			return fmt.Errorf("read PCAP: %w", err)
		}
		cap := capture.NewPacketCapture()
		packets, err := cap.LoadPcapBytes(data)
		if err != nil {
			return fmt.Errorf("parse PCAP: %w", err)
		}

		sc := scanner.NewScanner()
		if !scanNoDefault {
			sc.WithDefaults()
		}
		if scanRulesFile != "" {
			rd, err := os.ReadFile(scanRulesFile)
			if err != nil {
				return fmt.Errorf("read rules file: %w", err)
			}
			n, err := loadRulesByExt(sc, scanRulesFile, rd)
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "Loaded %d rules from %s\n", n, scanRulesFile)
		}

		re := reassembly.New()
		re.AddMany(packets)
		streams := re.Streams()

		items := collectIDS(sc, packets, streams)
		fmt.Fprintf(w, "Scanned %d packets with %d signatures: %d match(es)\n", len(packets), sc.Count(), len(items))

		out := make([]map[string]interface{}, 0, len(items))
		for _, it := range items {
			out = append(out, it.Summary())
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	},
}

func init() {
	scanCmd.Flags().StringVar(&scanRulesFile, "rules", "", "IDS rules file (.yaml/.json/.rules)")
	scanCmd.Flags().BoolVar(&scanNoDefault, "no-default-rules", false, "Disable built-in signatures")
	rootCmd.AddCommand(scanCmd)
}
