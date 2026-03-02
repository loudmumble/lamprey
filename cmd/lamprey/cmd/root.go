package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var version = "0.3.0-beta.1"

var rootCmd = &cobra.Command{
	Use:     "lamprey",
	Short:   "Lamprey — Real-time network traffic analysis companion",
	Version: version,
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.SetVersionTemplate("lamprey version {{.Version}}\n")
}
