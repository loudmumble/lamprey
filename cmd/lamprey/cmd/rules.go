package cmd

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/spf13/cobra"
)

var (
	rulesValidateSuricata bool
	rulesListSuricata     bool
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
		if rulesValidateSuricata {
			eng := scanner.NewRuleEngine()
			n, err := eng.LoadSuricataRulesFull(data)
			if err != nil {
				return fmt.Errorf("invalid suricata rules: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "OK: %d Suricata rule(s) loaded from %s\n", n, args[0])
			return nil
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
		if rulesListSuricata {
			if len(args) != 1 {
				return fmt.Errorf("--suricata requires a RULES_FILE argument")
			}
			data, err := os.ReadFile(args[0])
			if err != nil {
				return fmt.Errorf("read rules file: %w", err)
			}
			eng := scanner.NewRuleEngine()
			if _, err := eng.LoadSuricataRulesFull(data); err != nil {
				return err
			}
			fmt.Fprintf(w, "%-10s %-32s %-10s %s\n", "SID", "NAME", "SEVERITY", "CRITERIA")
			for _, r := range eng.Rules {
				fmt.Fprintf(w, "%-10d %-32s %-10s contents=%d pcres=%d flowbits=%d\n",
					r.SID, truncate(r.Name, 32), r.Severity,
					len(r.Contents), len(r.PCREs),
					len(r.FlowbitsIsset)+len(r.FlowbitsIsNotSet)+len(r.FlowbitsSet)+len(r.FlowbitsUnset)+len(r.FlowbitsToggle))
			}
			fmt.Fprintf(w, "\n%d Suricata rule(s).\n", eng.Count())
			return nil
		}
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
	rulesValidateCmd.Flags().BoolVar(&rulesValidateSuricata, "suricata", false, "Validate using the full Suricata rule engine (headers, multi-content, PCRE, flowbits)")
	rulesListCmd.Flags().BoolVar(&rulesListSuricata, "suricata", false, "List rules parsed by the full Suricata rule engine")
	rulesValidateCmd.SilenceUsage = true
	rulesListCmd.SilenceUsage = true
	rulesCmd.AddCommand(rulesValidateCmd)
	rulesCmd.AddCommand(rulesListCmd)
	rootCmd.AddCommand(rulesCmd)
}
