//go:build fieldlab && advlab && linux

package handover

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// figures are the table's columns per measure: key, unit, and whether higher is better.
var figures = map[string][]struct {
	key    string
	higher bool
}{
	"down": {{"resume_ms", false}, {"recover_ms", false}, {"goodput_mbit", true}, {"stall_ms", false}, {"survived", true}, {"pre_mbit", true}, {"early_switches", false}, {"returns", true}},
	"new":  {{"first_ok_ms", false}, {"outage_ms", false}, {"ok_share", true}, {"p50_ms", false}, {"p95_ms", false}},
}

// Summarize renders every scenario and measure: per row the mean and its 95 % Student-t interval over the kept
// runs (a failed run counts at its penalty), then, for the first row (the reference) against each other row, the
// paired difference over the runs both have (paired by index) with its interval.
func Summarize(recs []Record) string {
	var b strings.Builder
	var rows []string
	for _, r := range recs {
		if !slices.Contains(rows, r.Row) {
			rows = append(rows, r.Row)
		}
	}
	for _, sc := range Scenarios {
		for _, m := range []string{"down", "new"} {
			byRow := map[string]map[int]Record{}
			for _, r := range recs {
				if r.Scenario != sc.Key || r.Measure != m || r.Harness != "" {
					continue
				}
				if byRow[r.Row] == nil {
					byRow[r.Row] = map[int]Record{}
				}
				byRow[r.Row][r.Index] = r
			}
			if len(byRow) == 0 {
				continue
			}
			fmt.Fprintf(&b, "\n### %s — measure `%s`\n\n%s\n\n", sc.Key, m, sc.Name)
			cols := figures[m]
			b.WriteString("| row | n | failed |")
			for _, c := range cols {
				b.WriteString(" " + c.key + " |")
			}
			b.WriteString("\n|---|---|---|" + strings.Repeat("---|", len(cols)) + "\n")
			for _, name := range rows {
				runs := byRow[name]
				if len(runs) == 0 {
					continue
				}
				failed := 0
				for _, r := range runs {
					if r.Err != "" {
						failed++
					}
				}
				fmt.Fprintf(&b, "| %s | %d | %d |", name, len(runs), failed)
				for _, c := range cols {
					var vals []float64
					for _, r := range runs {
						if v, ok := r.Values[c.key]; ok {
							vals = append(vals, v)
						}
					}
					s := fieldlab.Summarize(vals)
					fmt.Fprintf(&b, " %.4g [%.4g, %.4g] |", s.Mean, s.Lo, s.Hi)
				}
				b.WriteString("\n")
			}
			// Paired differences against each Solomon row.
			for _, ref := range rows {
				if !strings.HasPrefix(ref, "Solomon") || len(byRow[ref]) == 0 {
					continue
				}
				fmt.Fprintf(&b, "\nPaired, %s minus the row (mean difference [95 %% interval], pairs):\n\n| row |", ref)
				for _, c := range cols[:4] {
					b.WriteString(" " + c.key + " |")
				}
				b.WriteString("\n|---|" + strings.Repeat("---|", 4) + "\n")
				for _, name := range rows {
					if name == ref || len(byRow[name]) == 0 {
						continue
					}
					fmt.Fprintf(&b, "| %s |", name)
					for _, c := range cols[:4] {
						var diffs []float64
						for i, r := range byRow[ref] {
							if o, ok := byRow[name][i]; ok {
								diffs = append(diffs, r.Values[c.key]-o.Values[c.key])
							}
						}
						s := fieldlab.Summarize(diffs)
						mark := ""
						if s.N >= 10 && (s.Lo > 0 || s.Hi < 0) {
							if (s.Mean > 0) == c.higher {
								mark = " ▲"
							} else {
								mark = " ▼"
							}
						}
						fmt.Fprintf(&b, " %.4g [%.4g, %.4g], %d%s |", s.Mean, s.Lo, s.Hi, s.N, mark)
					}
					b.WriteString("\n")
				}
			}
		}
	}
	return b.String()
}
