package cmd

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/loudmumble/lamprey/pkg/store"
	"github.com/spf13/cobra"
)

var historyFormat string

var historyCmd = &cobra.Command{
	Use:   "history",
	Short: "Inspect and diff saved analysis sessions (from `analyze --save`)",
}

var historyListCmd = &cobra.Command{
	Use:   "list STORE_FILE",
	Short: "List all saved analysis sessions in a JSONL store",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		fmtLower := strings.ToLower(strings.TrimSpace(historyFormat))
		if fmtLower != "table" && fmtLower != "json" {
			return fmt.Errorf("invalid --format %q (use table or json)", historyFormat)
		}
		recs, err := store.Open(args[0]).FilterByKind("analysis")
		if err != nil {
			return err
		}
		if fmtLower == "json" {
			if recs == nil {
				recs = []store.Record{}
			}
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(recs)
		}
		if len(recs) == 0 {
			fmt.Fprintln(w, "No saved sessions found.")
			return nil
		}
		for i, r := range recs {
			fmt.Fprintf(w, "[%d] %s | kind=%s | source=%s | packets=%v | findings=%v\n",
				i, r.Time.Format("2006-01-02T15:04:05Z"), r.Kind, r.Source,
				r.Payload["packets"], r.Payload["findings"])
		}
		return nil
	},
}

var historyDiffCmd = &cobra.Command{
	Use:   "diff STORE_FILE [BASE_IDX] [CURR_IDX]",
	Short: "Diff two saved analysis sessions (defaults to comparing the last two)",
	Args:  cobra.RangeArgs(1, 3),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		recs, err := store.Open(args[0]).FilterByKind("analysis")
		if err != nil {
			return err
		}
		if len(recs) < 2 {
			return fmt.Errorf("need at least 2 saved analysis sessions to diff (found %d)", len(recs))
		}
		baseIdx := len(recs) - 2
		currIdx := len(recs) - 1
		if len(args) >= 2 {
			baseIdx, err = strconv.Atoi(args[1])
			if err != nil || baseIdx < 0 || baseIdx >= len(recs) {
				return fmt.Errorf("invalid base index %q (valid: 0..%d)", args[1], len(recs)-1)
			}
		}
		if len(args) == 3 {
			currIdx, err = strconv.Atoi(args[2])
			if err != nil || currIdx < 0 || currIdx >= len(recs) {
				return fmt.Errorf("invalid current index %q (valid: 0..%d)", args[2], len(recs)-1)
			}
		}
		if baseIdx == currIdx {
			return fmt.Errorf("base index and current index must differ (both are %d)", baseIdx)
		}

		diff := store.DiffSessions(recs[baseIdx], recs[currIdx])
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(diff)
	},
}

func init() {
	historyListCmd.Flags().StringVar(&historyFormat, "format", "table", "Output format: table or json")
	historyCmd.AddCommand(historyListCmd, historyDiffCmd)
	rootCmd.AddCommand(historyCmd)
}
