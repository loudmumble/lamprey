package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/loudmumble/lamprey/internal/stream"
	"github.com/spf13/cobra"
)

var (
	streamHost string
	streamPort int
)

var streamCmd = &cobra.Command{
	Use:   "stream",
	Short: "Start the real-time WebSocket streaming server",
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()

		server := stream.NewStreamServer(streamHost, streamPort)
		info := server.Start()

		fmt.Fprintf(w, "Streaming server started on ws://%s:%v\n", info["host"], info["port"])
		fmt.Fprintln(w, "Use Ctrl+C to stop.")

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh

		fmt.Fprintln(w, "\nShutting down...")
		server.Stop()
		return nil
	},
}

func init() {
	streamCmd.Flags().StringVar(&streamHost, "host", "127.0.0.1", "WebSocket bind host")
	streamCmd.Flags().IntVar(&streamPort, "port", 8765, "WebSocket bind port")
	rootCmd.AddCommand(streamCmd)
}
