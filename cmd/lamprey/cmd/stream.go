package cmd

import (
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
	streamHost  string
	streamPort  int
	streamPcap  string
	streamIface string
)

var streamCmd = &cobra.Command{
	Use:   "stream",
	Short: "Start the real-time WebSocket analysis streaming server",
	Long: "Serves analysis events over WebSocket at /ws. Feed it from a PCAP file " +
		"with --pcap (events are replayed to connected clients) or from a live " +
		"interface with --iface (Linux, requires CAP_NET_RAW).",
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()

		server := stream.NewStreamServer(streamHost, streamPort)
		info := server.Start()
		fmt.Fprintf(w, "Streaming server started on ws://%s:%v/ws\n", info["host"], info["port"])

		diss := dissector.NewProtocolDissector(true)

		switch {
		case streamPcap != "":
			data, err := os.ReadFile(streamPcap)
			if err != nil {
				return fmt.Errorf("read PCAP: %w", err)
			}
			cap := capture.NewPacketCapture()
			packets, err := cap.LoadPcapBytes(data)
			if err != nil {
				return fmt.Errorf("parse PCAP: %w", err)
			}
			fmt.Fprintf(w, "Broadcasting %d packets from %s to connected clients.\n", len(packets), streamPcap)
			feedPackets(server, diss, packets)
			fmt.Fprintf(w, "Done broadcasting. Server still listening; Ctrl-C to stop.\n")
		case streamIface != "":
			fmt.Fprintf(w, "Live-streaming from %s. Ctrl-C to stop.\n", streamIface)
			cap := capture.NewPacketCapture()
			go func() {
				_ = cap.StartLiveCapture(streamIface, func(p *capture.ParsedPacket) {
					broadcastPacket(server, diss, p)
				})
			}()
		default:
			fmt.Fprintln(w, "No source (--pcap/--iface). Server idle; Ctrl-C to stop.")
		}

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh

		fmt.Fprintln(w, "\nShutting down...")
		server.Stop()
		return nil
	},
}

// feedPackets dissects and broadcasts a batch of packets, then a summary event.
func feedPackets(server *stream.StreamServer, diss *dissector.ProtocolDissector, packets []*capture.ParsedPacket) {
	protoCounts := map[string]int{}
	for _, p := range packets {
		d := broadcastPacket(server, diss, p)
		protoCounts[string(d.Protocol)]++
	}
	data := map[string]interface{}{"packet_count": len(packets)}
	for k, v := range protoCounts {
		data["proto_"+k] = v
	}
	server.Broadcast(&stream.WSMessage{Event: "summary", Data: data, Timestamp: float64(time.Now().Unix())})
}

func broadcastPacket(server *stream.StreamServer, diss *dissector.ProtocolDissector, p *capture.ParsedPacket) *dissector.DissectionResult {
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
	return d
}

func init() {
	streamCmd.Flags().StringVar(&streamHost, "host", "127.0.0.1", "WebSocket bind host")
	streamCmd.Flags().IntVar(&streamPort, "port", 8765, "WebSocket bind port")
	streamCmd.Flags().StringVar(&streamPcap, "pcap", "", "Replay a PCAP file as analysis events")
	streamCmd.Flags().StringVar(&streamIface, "iface", "", "Live-capture an interface and stream events (Linux)")
	rootCmd.AddCommand(streamCmd)
}
