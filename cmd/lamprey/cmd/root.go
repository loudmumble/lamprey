package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/loudmumble/lamprey/internal/darkwarden"
	"github.com/loudmumble/lamprey/internal/marshald"
)

var version = "0.3.0-beta.1"

var (
	dwURL       string
	dwToken     string
	dwCA        string
	marshaldURL string
	dataDir     string
)

var rootCmd = &cobra.Command{
	Use:     "lamprey",
	Short:   "Lamprey — Real-time network traffic analysis companion",
	Version: version,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		if dwURL != "" {
			svidDir := dataDir + "/svid"
			var svid *darkwarden.SVID
			var err error
			svid, err = darkwarden.Load(svidDir)
			if err != nil {
				if dwToken == "" {
					return nil
				}
				trustCA := []byte(dwCA)
				if len(trustCA) == 0 {
					caPath := dataDir + "/ca.pem"
					if trustCA, err = os.ReadFile(caPath); err != nil {
						return fmt.Errorf("darkwarden: no CA: %w", err)
					}
				}
				svid, err = darkwarden.Enroll(ctx, dwURL, dwToken, trustCA)
				if err != nil {
					return fmt.Errorf("darkwarden enroll: %w", err)
				}
				svid.Save(svidDir)
			}
			go func() {
				darkwarden.AutoRenew(ctx, dwURL, svidDir, svid, 30*1000000000, nil)
			}()
		}
		if marshaldURL != "" {
			client := marshald.NewClient(marshaldURL, dataDir, "")
			if client != nil {
				go client.Register()
			}
		}
		return nil
	},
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
	rootCmd.PersistentFlags().StringVar(&dwURL, "dw-url", "", "Darkwarden authority URL")
	rootCmd.PersistentFlags().StringVar(&dwToken, "dw-token", "", "Darkwarden join token")
	rootCmd.PersistentFlags().StringVar(&dwCA, "dw-ca", "", "Darkwarden CA PEM")
	rootCmd.PersistentFlags().StringVar(&marshaldURL, "marshald-url", "", "Marshald URL")
	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", os.Getenv("LAMPREY_DATA_DIR"), "Data directory")
	if dataDir == "" {
		dataDir = "~/.lamprey"
	}
}
