package cmd

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/target"
	"github.com/spf13/cobra"
)

var hostsCmd = &cobra.Command{
	Use:   "hosts PCAP_FILE",
	Short: "Discover and profile hosts from a PCAP file",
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
		ti := target.NewTargetIdentifier()
		if err := cap.StreamPackets(f, func(p *capture.ParsedPacket) error {
			ti.Process(p)
			return nil
		}); err != nil {
			return fmt.Errorf("parse PCAP: %w", err)
		}
		allHosts := ti.GetAllHosts()

		if len(allHosts) == 0 {
			fmt.Fprintln(w, "No hosts discovered.")
			return nil
		}

		fmt.Fprintf(w, "Discovered %d host(s):\n", len(allHosts))
		for _, h := range allHosts {
			portNums := make([]int, 0, len(h.Services))
			for p := range h.Services {
				portNums = append(portNums, p)
			}
			sort.Ints(portNums)
			ports := make([]string, len(portNums))
			for i, p := range portNums {
				ports[i] = fmt.Sprintf("%d", p)
			}
			osStr := strings.Join(h.OSHints, ", ")
			if osStr == "" {
				osStr = "?"
			}
			portStr := strings.Join(ports, ", ")
			if portStr == "" {
				portStr = "none"
			}
			fmt.Fprintf(w, "  %s | OS: %s | Ports: %s | Packets: %d\n", h.IP, osStr, portStr, h.TotalPackets)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(hostsCmd)
}
