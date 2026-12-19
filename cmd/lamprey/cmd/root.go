package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/loudmumble/lamprey/internal/darkwarden"
	"github.com/loudmumble/lamprey/internal/marshald"
)

var version = "0.5.0-RC"

var (
	dwURL       string
	dwToken     string
	dwCA        string
	marshaldURL string
	dataDir     string
)

func expandDataDir(dir string) string {
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, ".lamprey")
		}
		return ".lamprey"
	}
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(dir, "~"))
		}
	}
	return dir
}

var rootCmd = &cobra.Command{
	Use:     "lamprey",
	Short:   "Lamprey — Real-time network traffic analysis companion",
	Version: version,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		resolvedDataDir := expandDataDir(dataDir)
		if dwURL != "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "Warning: Darkwarden integration is experimental. Lamprey enrols and renews an identity, but does not yet use it for mTLS or denylist checks.")
			svidDir := filepath.Join(resolvedDataDir, "svid")
			var svid *darkwarden.SVID
			var err error
			svid, err = darkwarden.Load(svidDir)
			if err != nil {
				token := dwToken
				if token == "" {
					token = os.Getenv("DARKWARDEN_JOIN_TOKEN")
				}
				if token == "" {
					return fmt.Errorf("darkwarden: no saved SVID in %s and no --dw-token / DARKWARDEN_JOIN_TOKEN provided", svidDir)
				}
				trustCA := []byte(dwCA)
				// --dw-ca accepts either a PEM file path or inline PEM text.
				if dwCA != "" && !strings.Contains(dwCA, "-----BEGIN") {
					if trustCA, err = os.ReadFile(dwCA); err != nil {
						return fmt.Errorf("darkwarden: read --dw-ca: %w", err)
					}
				}
				if len(trustCA) == 0 {
					caPath := filepath.Join(resolvedDataDir, "ca.pem")
					if trustCA, err = os.ReadFile(caPath); err != nil {
						return fmt.Errorf("darkwarden: no CA: %w", err)
					}
				}
				svid, err = darkwarden.Enroll(ctx, dwURL, token, trustCA)
				if err != nil {
					return fmt.Errorf("darkwarden enroll: %w", err)
				}
				if err := svid.Save(svidDir); err != nil {
					return fmt.Errorf("darkwarden save SVID: %w", err)
				}
			}
			go func() {
				_ = darkwarden.AutoRenew(ctx, dwURL, svidDir, svid, 30*time.Second, nil)
			}()
		}
		if marshaldURL != "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "Warning: Marshald registration is experimental and best-effort; it may not complete before short commands exit.")
			client := marshald.NewClient(marshaldURL, resolvedDataDir, fmt.Sprintf(":%d", streamPort))
			if client != nil {
				go client.Register()
			}
		}
		return nil
	},
}

// Execute runs the root command.
func Execute() {
	// Cobra's own error printing is silenced so each error is reported once.
	rootCmd.SilenceErrors = true
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.SetVersionTemplate("lamprey version {{.Version}}\n")
	rootCmd.PersistentFlags().StringVar(&dwURL, "dw-url", "", "Experimental: Darkwarden authority HTTPS URL")
	rootCmd.PersistentFlags().StringVar(&dwToken, "dw-token", "", "Darkwarden join token (prefer DARKWARDEN_JOIN_TOKEN env var)")
	rootCmd.PersistentFlags().StringVar(&dwCA, "dw-ca", "", "Darkwarden CA: PEM file path or inline PEM")
	rootCmd.PersistentFlags().StringVar(&marshaldURL, "marshald-url", "", "Experimental: Marshald agent registry URL")
	// Experimental integrations: kept working for existing users, hidden from
	// --help until they do something useful end to end.
	for _, f := range []string{"dw-url", "dw-token", "dw-ca", "marshald-url"} {
		_ = rootCmd.PersistentFlags().MarkHidden(f)
	}
	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", os.Getenv("LAMPREY_DATA_DIR"), "Data directory (default ~/.lamprey)")
}
