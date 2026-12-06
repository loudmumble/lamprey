package cmd

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/loudmumble/lamprey/pkg/alert"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/filter"
	"github.com/spf13/cobra"
)

var (
	sniffList         bool
	sniffFilter       string
	sniffWrite        string
	sniffCount        int
	sniffDuration     time.Duration
	sniffQuiet        bool
	sniffRules        string
	sniffSuricata     string
	sniffIOC          string
	sniffAlertFile    string
	sniffAlertFormat  string
	sniffAlertWebhook string
	sniffAlertDedup   time.Duration
	sniffRotateSize   string
	sniffRotateFiles  int
)

var sniffCmd = &cobra.Command{
	Use:   "sniff [INTERFACE]",
	Short: "Live-capture and analyze traffic on a network interface (Linux)",
	Long: "Captures packets from a network interface via a pure-Go raw socket " +
		"(no libpcap). Supports a tcpdump-style filter, writing to a PCAP file, " +
		"and packet-count / duration limits. Live capture requires Linux and " +
		"elevated privileges (CAP_NET_RAW).",
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		ew := cmd.ErrOrStderr()

		if sniffList {
			return listInterfaces(cmd)
		}
		if len(args) != 1 {
			return fmt.Errorf("specify an interface (or --list to enumerate)")
		}
		iface := args[0]

		flt, err := filter.Compile(sniffFilter)
		if err != nil {
			return err
		}

		if sniffRotateSize != "" && sniffWrite == "" {
			return fmt.Errorf("--rotate-size requires --write")
		}
		var pcapWriter interface {
			WritePacket(float64, []byte) error
		}
		if sniffWrite != "" {
			rotBytes, err := capture.ParseByteSize(sniffRotateSize)
			if err != nil {
				return fmt.Errorf("invalid --rotate-size: %w", err)
			}
			rw, err := capture.NewRotatingPcapWriter(sniffWrite, rotBytes, sniffRotateFiles)
			if err != nil {
				return fmt.Errorf("create pcap: %w", err)
			}
			defer rw.Close()
			pcapWriter = rw
		}

		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()
		if sniffDuration > 0 {
			ctx, cancel = context.WithTimeout(ctx, sniffDuration)
			defer cancel()
		}
		// Stop cleanly on Ctrl-C without leaking the signal goroutine.
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigCh)
		go func() {
			select {
			case <-sigCh:
				cancel()
			case <-ctx.Done():
			}
		}()

		sinks, cleanup, err := buildAlertSinksWithDedup(sniffAlertFile, sniffAlertFormat, sniffAlertWebhook, sniffAlertDedup)
		if err != nil {
			return err
		}
		defer cleanup()
		engine, err := newLiveEngineWithOpts(sinks, liveEngineOptions{
			RulesFile:    sniffRules,
			SuricataFile: sniffSuricata,
			IOCFile:      sniffIOC,
			Threshold:    2.0,
		})
		if err != nil {
			return err
		}

		// Prefer an in-kernel BPF filter when the expression supports it.
		bpfProg, kernelBPF := filter.CompileBPF(sniffFilter)
		mode := "userspace filter"
		if kernelBPF {
			mode = "kernel BPF filter"
		}

		var mu sync.Mutex
		matched, alerts := 0, 0
		fmt.Fprintf(ew, "Sniffing on %s (filter=%q, %s). Ctrl-C to stop.\n", iface, sniffFilter, mode)

		cap := capture.NewPacketCapture()
		err = cap.StartLiveCaptureCtxBPF(ctx, iface, bpfProg, func(p *capture.ParsedPacket) bool {
			if !flt.Match(p) {
				return true
			}
			if pcapWriter != nil {
				if werr := pcapWriter.WritePacket(p.Timestamp, p.RawData); werr != nil {
					fmt.Fprintf(ew, "pcap write error: %v\n", werr)
				}
			}
			proto, events := engine.process(p) // runs full pipeline + emits alerts

			mu.Lock()
			matched++
			alerts += len(events)
			n := matched
			mu.Unlock()

			if !sniffQuiet {
				printLive(w, proto, p, events)
			}
			if sniffCount > 0 && n >= sniffCount {
				return false
			}
			return true
		})
		flushed := engine.flush()
		mu.Lock()
		alerts += len(flushed)
		finalMatched, finalAlerts := matched, alerts
		mu.Unlock()
		fmt.Fprintf(ew, "\nCaptured %d matching packet(s); %d alert(s).\n", finalMatched, finalAlerts)
		return err
	},
}

func printLive(w interface{ Write([]byte) (int, error) }, proto string, p *capture.ParsedPacket, events []alert.Event) {
	src, dst := "?", "?"
	if p.IP != nil {
		src, dst = p.IP.SrcIP, p.IP.DstIP
	}
	sp, dp, _ := p.L4Ports()
	line := fmt.Sprintf("[%.3f] %s:%d -> %s:%d  %s", p.Timestamp, src, sp, dst, dp, proto)
	if len(events) > 0 {
		line += fmt.Sprintf("  !! %d finding(s)", len(events))
	}
	fmt.Fprintln(w, line)
}

func listInterfaces(cmd *cobra.Command) error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	for _, i := range ifaces {
		flags := "down"
		if i.Flags&net.FlagUp != 0 {
			flags = "up"
		}
		fmt.Fprintf(w, "%-16s %s\n", i.Name, flags)
	}
	return nil
}

func init() {
	sniffCmd.Flags().BoolVar(&sniffList, "list", false, "List available interfaces and exit")
	sniffCmd.Flags().StringVar(&sniffFilter, "filter", "", "Capture filter (e.g. \"tcp and port 443\")")
	sniffCmd.Flags().StringVar(&sniffWrite, "write", "", "Write captured packets to a PCAP file")
	sniffCmd.Flags().IntVar(&sniffCount, "count", 0, "Stop after N matching packets (0 = unlimited)")
	sniffCmd.Flags().DurationVar(&sniffDuration, "duration", 0, "Stop after this duration (e.g. 30s)")
	sniffCmd.Flags().BoolVar(&sniffQuiet, "quiet", false, "Suppress per-packet output")
	sniffCmd.Flags().StringVar(&sniffRules, "rules", "", "Additional IDS rules file (.yaml/.json/.rules)")
	sniffCmd.Flags().StringVar(&sniffSuricata, "suricata", "", "Advanced Suricata rules file (headers, multi-content, PCRE, flowbits)")
	sniffCmd.Flags().StringVar(&sniffIOC, "ioc", "", "Local IOC feed file (IPs/domains/JA3/JA4) to match live")
	sniffCmd.Flags().StringVar(&sniffAlertFile, "alert-file", "", "Append live findings as alerts to a file")
	sniffCmd.Flags().StringVar(&sniffAlertFormat, "alert-format", "jsonl", "Alert format: jsonl, cef, leef, syslog")
	sniffCmd.Flags().StringVar(&sniffAlertWebhook, "alert-webhook", "", "POST live findings as JSON to this webhook URL")
	sniffCmd.Flags().DurationVar(&sniffAlertDedup, "alert-dedup", 60*time.Second, "Suppress duplicate live alerts within this window (0 = disable)")
	sniffCmd.Flags().StringVar(&sniffRotateSize, "rotate-size", "", "Rotate --write PCAP file at this size (e.g. 100MB, 1GB)")
	sniffCmd.Flags().IntVar(&sniffRotateFiles, "rotate-files", 5, "Max rotated PCAP files to retain when --rotate-size is set")
	rootCmd.AddCommand(sniffCmd)
}
