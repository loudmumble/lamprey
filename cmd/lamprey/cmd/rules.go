package cmd

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/spf13/cobra"
)

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "Manage and inspect IDS signature rules",
}

var rulesValidateCmd = &cobra.Command{
	Use:   "validate RULES_FILE",
	Short: "Parse a rules file and report how many signatures load (and any errors)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return fmt.Errorf("read rules file: %w", err)
		}
		sc := scanner.NewScanner()
		n, err := loadRulesByExt(sc, args[0], data)
		if err != nil {
			return fmt.Errorf("invalid rules: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "OK: %d signature(s) loaded from %s\n", n, args[0])
		return nil
	},
}

var rulesListCmd = &cobra.Command{
	Use:   "list [RULES_FILE]",
	Short: "List signatures (built-in, plus a rules file if given)",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		sc := scanner.NewScanner().WithDefaults()
		if len(args) == 1 {
			data, err := os.ReadFile(args[0])
			if err != nil {
				return fmt.Errorf("read rules file: %w", err)
			}
			if _, err := loadRulesByExt(sc, args[0], data); err != nil {
				return err
			}
		}
		fmt.Fprintf(w, "%-32s %-10s %s\n", "NAME", "SEVERITY", "PATTERN(hex)")
		for _, s := range sc.Signatures {
			fmt.Fprintf(w, "%-32s %-10s %s\n", truncate(s.Name, 32), s.Severity, hex.EncodeToString(s.Pattern))
		}
		fmt.Fprintf(w, "\n%d signature(s).\n", sc.Count())
		return nil
	},
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func init() {
	rulesValidateCmd.SilenceUsage = true
	rulesCmd.AddCommand(rulesValidateCmd)
	rulesCmd.AddCommand(rulesListCmd)
	rootCmd.AddCommand(rulesCmd)
}
