package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/loudmumble/lamprey/pkg/alert"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/filter"
	"github.com/loudmumble/lamprey/pkg/hostattr"
	"github.com/spf13/cobra"
)

var (
	monitorFilter       string
	monitorRules        string
	monitorSuricata     string
	monitorIOC          string
	monitorDuration     time.Duration
	monitorAlertFile    string
	monitorAlertFormat  string
	monitorAlertWebhook string
	monitorAlertDedup   time.Duration
	monitorQuiet        bool
)

var monitorCmd = &cobra.Command{
	Use:   "monitor INTERFACE",
	Short: "Live network detection with host process attribution (NDR + endpoint)",
	Long: "Captures live traffic and runs the full detection pipeline, annotating " +
		"each flow with the owning host process via the syscalld sensor library. " +
		"Process attribution requires a Linux build with `-tags syscalld` and " +
		"elevated privileges; without it, monitor runs capture+detection only.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		ew := cmd.ErrOrStderr()
		iface := args[0]

		flt, err := filter.Compile(monitorFilter)
		if err != nil {
			return err
		}
		bpfProg, kernelBPF := filter.CompileBPF(monitorFilter)

		sinks, cleanup, err := buildAlertSinksWithDedup(monitorAlertFile, monitorAlertFormat, monitorAlertWebhook, monitorAlertDedup)
		if err != nil {
			return err
		}
		defer cleanup()
		engine, err := newLiveEngineWithOpts(sinks, liveEngineOptions{
			RulesFile:    monitorRules,
			SuricataFile: monitorSuricata,
			IOCFile:      monitorIOC,
			Threshold:    2.0,
		})
		if err != nil {
			return err
		}

		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()
		if monitorDuration > 0 {
			ctx, cancel = context.WithTimeout(ctx, monitorDuration)
			defer cancel()
		}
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

		attr := hostattr.New()
		if attr.Available() {
			if err := attr.Start(ctx); err != nil {
				return fmt.Errorf("start host attribution: %w", err)
			}
			defer attr.Stop()
			fmt.Fprintln(ew, "Process attribution: ENABLED (syscalld)")
		} else {
			fmt.Fprintln(ew, "Process attribution: disabled (rebuild with -tags syscalld on Linux to enable)")
		}

		mode := "userspace filter"
		if kernelBPF {
			mode = "kernel BPF filter"
		}
		fmt.Fprintf(ew, "Monitoring %s (filter=%q, %s). Ctrl-C to stop.\n", iface, monitorFilter, mode)

		matched, alerts := 0, 0
		cap := capture.NewPacketCapture()
		err = cap.StartLiveCaptureCtxBPF(ctx, iface, bpfProg, func(p *capture.ParsedPacket) bool {
			if !flt.Match(p) {
				return true
			}
			matched++
			proto, events := engine.detect(p)

			// Attribute the flow to a process, annotate findings, then emit.
			procStr := ""
			if sp, dp, ok := p.L4Ports(); ok && p.IP != nil {
				if proc, found := attr.Lookup(p.IP.SrcIP, sp, p.IP.DstIP, dp); found {
					procStr = proc.String()
					for i := range events {
						if events[i].Fields == nil {
							events[i].Fields = map[string]string{}
						}
						events[i].Fields["process"] = procStr
						events[i].Fields["pid"] = fmt.Sprintf("%d", proc.PID)
					}
				}
			}
			engine.emitAll(events)
			alerts += len(events)

			if !monitorQuiet {
				printMonitor(w, proto, procStr, p, events)
			}
			return true
		})
		flushed := engine.flushDetect()
		for i := range flushed {
			var sp, dp int
			if flushed[i].Fields != nil {
				_, _ = fmt.Sscanf(flushed[i].Fields["src_port"], "%d", &sp)
				_, _ = fmt.Sscanf(flushed[i].Fields["dst_port"], "%d", &dp)
			}
			if sp > 0 && dp > 0 {
				if proc, found := attr.Lookup(flushed[i].Src, sp, flushed[i].Dst, dp); found {
					if flushed[i].Fields == nil {
						flushed[i].Fields = map[string]string{}
					}
					flushed[i].Fields["process"] = proc.String()
					flushed[i].Fields["pid"] = fmt.Sprintf("%d", proc.PID)
				}
			}
		}
		engine.emitAll(flushed)
		alerts += len(flushed)
		fmt.Fprintf(ew, "\nObserved %d packet(s); %d alert(s).\n", matched, alerts)
		return err
	},
}

func printMonitor(w interface{ Write([]byte) (int, error) }, proto, proc string, p *capture.ParsedPacket, events []alert.Event) {
	src, dst := "?", "?"
	if p.IP != nil {
		src, dst = p.IP.SrcIP, p.IP.DstIP
	}
	sp, dp, _ := p.L4Ports()
	line := fmt.Sprintf("[%.3f] %s:%d -> %s:%d  %s", p.Timestamp, src, sp, dst, dp, proto)
	if proc != "" {
		line += "  proc=" + proc
	}
	if len(events) > 0 {
		line += fmt.Sprintf("  !! %d finding(s)", len(events))
	}
	fmt.Fprintln(w, line)
}

func init() {
	monitorCmd.Flags().StringVar(&monitorFilter, "filter", "", "Capture filter (e.g. \"tcp and port 443\")")
	monitorCmd.Flags().StringVar(&monitorRules, "rules", "", "Additional IDS rules file (.yaml/.json/.rules)")
	monitorCmd.Flags().StringVar(&monitorSuricata, "suricata", "", "Advanced Suricata rules file (headers, multi-content, PCRE, flowbits)")
	monitorCmd.Flags().StringVar(&monitorIOC, "ioc", "", "Local IOC feed file (IPs/domains/JA3/JA4) to match live")
	monitorCmd.Flags().DurationVar(&monitorDuration, "duration", 0, "Stop after this duration (e.g. 60s)")
	monitorCmd.Flags().StringVar(&monitorAlertFile, "alert-file", "", "Append findings as alerts to a file")
	monitorCmd.Flags().StringVar(&monitorAlertFormat, "alert-format", "jsonl", "Alert format: jsonl, cef, leef, syslog")
	monitorCmd.Flags().StringVar(&monitorAlertWebhook, "alert-webhook", "", "POST findings as JSON to this webhook URL")
	monitorCmd.Flags().DurationVar(&monitorAlertDedup, "alert-dedup", 60*time.Second, "Suppress duplicate live alerts within this window (0 = disable)")
	monitorCmd.Flags().BoolVar(&monitorQuiet, "quiet", false, "Suppress per-packet output")
	monitorCmd.SilenceUsage = true
	rootCmd.AddCommand(monitorCmd)
}
