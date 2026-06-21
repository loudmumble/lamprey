package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/loudmumble/lamprey/pkg/probe"
	"github.com/spf13/cobra"
)

var (
	probePorts       string
	probeTimeout     time.Duration
	probeConcurrency int
	probeBanner      bool
	probeDiscover    bool
)

var probeCmd = &cobra.Command{
	Use:   "probe TARGET",
	Short: "Active recon: TCP connect scan, banner grab, and host discovery",
	Long: "Probes a host (or CIDR with --discover) using TCP connect scanning — " +
		"no raw sockets, no CGO. Authorized use only.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		ew := cmd.ErrOrStderr()
		target := args[0]

		ports, err := probe.ParsePorts(probePorts)
		if err != nil {
			return err
		}
		cfg := probe.Config{Timeout: probeTimeout, Concurrency: probeConcurrency, GrabBanner: probeBanner}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}

		if probeDiscover {
			fmt.Fprintf(ew, "Discovering live hosts in %s across %d port(s)...\n", target, len(ports))
			hosts, err := probe.DiscoverHosts(ctx, target, ports, cfg)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]interface{}{"hosts": hosts, "total": len(hosts)})
		}

		fmt.Fprintf(ew, "Scanning %s across %d port(s)...\n", target, len(ports))
		open := probe.OpenPorts(ctx, target, ports, cfg)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]interface{}{"host": target, "open_ports": open, "total": len(open)})
	},
}

func init() {
	probeCmd.Flags().StringVar(&probePorts, "ports", "21,22,23,25,53,80,110,143,443,445,587,993,995,3306,3389,5432,6379,8080,8443", "Ports to scan (e.g. \"22,80,443,8000-8100\")")
	probeCmd.Flags().DurationVar(&probeTimeout, "timeout", 2*time.Second, "Per-connection timeout")
	probeCmd.Flags().IntVar(&probeConcurrency, "concurrency", 100, "Max concurrent connections")
	probeCmd.Flags().BoolVar(&probeBanner, "banner", false, "Grab service banners from open ports")
	probeCmd.Flags().BoolVar(&probeDiscover, "discover", false, "Treat TARGET as a CIDR and list live hosts")
	probeCmd.SilenceUsage = true
	rootCmd.AddCommand(probeCmd)
}
