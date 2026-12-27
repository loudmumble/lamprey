package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/dissector"
	"github.com/loudmumble/lamprey/pkg/stream"
	"github.com/spf13/cobra"
)

var (
	streamHost         string
	streamPort         int
	streamPcap         string
	streamIface        string
	streamToken        string
	streamTLSCert      string
	streamTLSKey       string
	streamAllowOrigins []string
	streamReplayBuffer int
)

var streamCmd = &cobra.Command{
	Use:   "stream",
	Short: "Start the real-time WebSocket analysis streaming server",
	Long: "Serves analysis events over WebSocket at /ws. Feed it from a PCAP file " +
		"with --pcap (events are replayed to connected clients) or from a live " +
		"interface with --iface (Linux, requires CAP_NET_RAW).",
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		ew := cmd.ErrOrStderr()
		if streamPcap != "" && streamIface != "" {
			return fmt.Errorf("specify either --pcap or --iface, not both")
		}

		server := stream.NewStreamServer(streamHost, streamPort)
		tok := streamToken
		if tok == "" {
			tok = os.Getenv("LAMPREY_STREAM_TOKEN")
		}
		server.AuthToken = tok
		server.TLSCertFile = streamTLSCert
		server.TLSKeyFile = streamTLSKey
		server.AllowedOrigins = streamAllowOrigins
		if streamPcap != "" {
			server.ReplayOnConnect = true
		}
		if streamReplayBuffer > 0 {
			server.MaxMessageLog = streamReplayBuffer
		}

		info := server.Start()
		if errMsg, ok := info["error"].(string); ok && errMsg != "" {
			return fmt.Errorf("start stream server: %s", errMsg)
		}
		defer server.Stop()
		scheme := "ws"
		if streamTLSCert != "" && streamTLSKey != "" {
			scheme = "wss"
		}
		fmt.Fprintf(w, "Streaming server started on %s://%s:%v/ws\n", scheme, info["host"], info["port"])

		diss := dissector.NewProtocolDissector(true)
		engine, err := newLiveEngine(nil, "", 2.0)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigCh)

		var liveErrCh chan error
		switch {
		case streamPcap != "":
			cap := capture.NewPacketCapture()
			packets, err := cap.LoadPcap(streamPcap)
			if err != nil {
				return fmt.Errorf("read/parse PCAP: %w", err)
			}
			fmt.Fprintf(w, "Broadcasting %d packets from %s to connected clients.\n", len(packets), streamPcap)
			feedPacketsWithEngine(server, diss, engine, packets)
			if buffered, total := server.ReplayCoverage(); buffered < total {
				fmt.Fprintf(ew, "Warning: produced %d events but only the last %d are kept for replay; clients connecting now miss the first %d. Raise --replay-buffer to keep more.\n", total, buffered, total-buffered)
			}
			fmt.Fprintf(w, "Done broadcasting. Server still listening; Ctrl-C to stop.\n")
		case streamIface != "":
			fmt.Fprintf(w, "Live-streaming from %s. Ctrl-C to stop.\n", streamIface)
			liveErrCh = make(chan error, 1)
			cap := capture.NewPacketCapture()
			go func() {
				liveErrCh <- cap.StartLiveCaptureCtx(ctx, streamIface, func(p *capture.ParsedPacket) bool {
					broadcastPacketWithEngine(server, diss, engine, p)
					return true
				})
			}()
		default:
			fmt.Fprintln(w, "No source (--pcap/--iface). Server idle; Ctrl-C to stop.")
		}

		if liveErrCh != nil {
			select {
			case <-sigCh:
				cancel()
				<-liveErrCh
			case err := <-liveErrCh:
				if err != nil {
					return err
				}
			}
		} else {
			<-sigCh
		}

		fmt.Fprintln(w, "\nShutting down...")
		return nil
	},
}

// feedPackets dissects and broadcasts a batch of packets, then a summary event.
func feedPackets(server *stream.StreamServer, diss *dissector.ProtocolDissector, packets []*capture.ParsedPacket) {
	feedPacketsWithEngine(server, diss, nil, packets)
}

func feedPacketsWithEngine(server *stream.StreamServer, diss *dissector.ProtocolDissector, engine *liveEngine, packets []*capture.ParsedPacket) {
	protoCounts := map[string]int{}
	alertCount := 0
	for _, p := range packets {
		d, nAlerts := broadcastPacketWithEngine(server, diss, engine, p)
		protoCounts[string(d.Protocol)]++
		alertCount += nAlerts
	}
	if engine != nil {
		for _, ev := range engine.flushDetect() {
			alertCount++
			server.Broadcast(&stream.WSMessage{
				Event: "alert",
				Data: map[string]interface{}{
					"category": ev.Category,
					"severity": ev.Severity,
					"name":     ev.Name,
					"message":  ev.Message,
					"src_ip":   ev.Src,
					"dst_ip":   ev.Dst,
				},
				Timestamp: float64(ev.Time.Unix()),
			})
		}
	}
	data := map[string]interface{}{"packet_count": len(packets), "alert_count": alertCount}
	for k, v := range protoCounts {
		data["proto_"+k] = v
	}
	server.Broadcast(&stream.WSMessage{Event: "summary", Data: data, Timestamp: float64(time.Now().Unix())})
}

func broadcastPacket(server *stream.StreamServer, diss *dissector.ProtocolDissector, p *capture.ParsedPacket) *dissector.DissectionResult {
	d, _ := broadcastPacketWithEngine(server, diss, nil, p)
	return d
}

func broadcastPacketWithEngine(server *stream.StreamServer, diss *dissector.ProtocolDissector, engine *liveEngine, p *capture.ParsedPacket) (*dissector.DissectionResult, int) {
	d := diss.Dissect(p)
	data := map[string]interface{}{"protocol": string(d.Protocol), "cleartext": d.IsCleartext()}
	if p.IP != nil {
		data["src_ip"] = p.IP.SrcIP
		data["dst_ip"] = p.IP.DstIP
	}
	if sp, dp, ok := p.L4Ports(); ok {
		data["src_port"] = sp
		data["dst_port"] = dp
	}
	server.Broadcast(&stream.WSMessage{Event: "packet", Data: data, Timestamp: p.Timestamp})
	alertCount := 0
	if engine != nil {
		_, events := engine.detect(p)
		for _, ev := range events {
			alertCount++
			server.Broadcast(&stream.WSMessage{
				Event: "alert",
				Data: map[string]interface{}{
					"category": ev.Category,
					"severity": ev.Severity,
					"name":     ev.Name,
					"message":  ev.Message,
					"src_ip":   ev.Src,
					"dst_ip":   ev.Dst,
				},
				Timestamp: p.Timestamp,
			})
		}
	}
	return d, alertCount
}

func init() {
	streamCmd.Flags().StringVar(&streamHost, "host", "127.0.0.1", "WebSocket bind host")
	streamCmd.Flags().IntVar(&streamPort, "port", 8765, "WebSocket bind port")
	streamCmd.Flags().StringVar(&streamPcap, "pcap", "", "Replay a PCAP file as analysis events")
	streamCmd.Flags().IntVar(&streamReplayBuffer, "replay-buffer", 10000, "Events kept for replay to clients that connect after --pcap broadcasting")
	streamCmd.Flags().StringVar(&streamIface, "iface", "", "Live-capture an interface and stream events (Linux)")
	streamCmd.Flags().StringSliceVar(&streamAllowOrigins, "allow-origin", nil, "Extra browser Origin(s) allowed to connect, e.g. https://dash.example:8443 (loopback origins are always allowed)")
	streamCmd.Flags().StringVar(&streamToken, "token", "", "Bearer token required on /ws connections (or LAMPREY_STREAM_TOKEN env var)")
	streamCmd.Flags().StringVar(&streamTLSCert, "tls-cert", "", "TLS certificate PEM file (enables wss://)")
	streamCmd.Flags().StringVar(&streamTLSKey, "tls-key", "", "TLS private key PEM file (enables wss://)")
	rootCmd.AddCommand(streamCmd)
}
