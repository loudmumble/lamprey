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
	scanSuricata  string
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
		ew := cmd.ErrOrStderr()
		cap := capture.NewPacketCapture()
		packets, err := cap.LoadPcap(args[0])
		if err != nil {
			return fmt.Errorf("read/parse PCAP: %w", err)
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
			fmt.Fprintf(ew, "Loaded %d rules from %s\n", n, scanRulesFile)
		}

		re := reassembly.New()
		re.AddMany(packets)
		streams := re.Streams()

		items := collectIDS(sc, packets, streams)

		out := make([]map[string]interface{}, 0, len(items))
		for _, it := range items {
			out = append(out, it.Summary())
		}

		// Advanced Suricata rules (multi-content/pcre/flowbits) over TCP streams & UDP payloads.
		advHits := 0
		advRules := 0
		if scanSuricata != "" {
			rd, err := os.ReadFile(scanSuricata)
			if err != nil {
				return fmt.Errorf("read suricata rules: %w", err)
			}
			eng := scanner.NewRuleEngine()
			nr, err := eng.LoadSuricataRulesFull(rd)
			if err != nil {
				return err
			}
			advRules = nr
			fmt.Fprintf(ew, "Loaded %d advanced rule(s) from %s\n", nr, scanSuricata)
			for _, s := range streams {
				meta := &scanner.PacketMeta{Proto: "tcp", SrcIP: s.SrcIP, DstIP: s.DstIP, SrcPort: s.SrcPort, DstPort: s.DstPort}
				for _, h := range eng.ScanWithMeta(s.Data, scanner.FlowBitsKey("tcp", s.SrcIP, s.SrcPort, s.DstIP, s.DstPort), meta) {
					advHits++
					out = append(out, map[string]interface{}{
						"signature": h.Name, "sid": h.SID, "severity": h.Severity,
						"offset": h.Offset, "src_ip": s.SrcIP, "dst_ip": s.DstIP, "engine": "advanced",
					})
				}
			}
			for _, p := range packets {
				if p.TCP != nil || len(p.Payload) == 0 {
					continue
				}
				srcIP, dstIP := "", ""
				if p.IP != nil {
					srcIP, dstIP = p.IP.SrcIP, p.IP.DstIP
				}
				sp, dp, _ := p.L4Ports()
				proto := "udp"
				if p.UDP == nil && p.IP != nil {
					proto = p.IP.ProtocolName()
				}
				fk := scanner.FlowBitsKey(proto, srcIP, sp, dstIP, dp)
				meta := &scanner.PacketMeta{Proto: proto, SrcIP: srcIP, DstIP: dstIP, SrcPort: sp, DstPort: dp}
				for _, h := range eng.ScanWithMeta(p.Payload, fk, meta) {
					advHits++
					out = append(out, map[string]interface{}{
						"signature": h.Name, "sid": h.SID, "severity": h.Severity,
						"offset": h.Offset, "src_ip": srcIP, "dst_ip": dstIP, "engine": "advanced",
					})
				}
			}
		}

		fmt.Fprintf(ew, "Scanned %d packets with %d signatures: %d match(es)\n", len(packets), sc.Count()+advRules, len(items)+advHits)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	},
}

func init() {
	scanCmd.Flags().StringVar(&scanRulesFile, "rules", "", "IDS rules file (.yaml/.json/.rules)")
	scanCmd.Flags().StringVar(&scanSuricata, "suricata", "", "Advanced Suricata rules file (multi-content/pcre/flowbits)")
	scanCmd.Flags().BoolVar(&scanNoDefault, "no-default-rules", false, "Disable built-in signatures")
	rootCmd.AddCommand(scanCmd)
}
