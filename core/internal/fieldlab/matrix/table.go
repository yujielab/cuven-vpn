//go:build fieldlab && advlab && linux

package matrix

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// Table renders the matrix: one table per path class (contenders down, measures across, each figure the mean and
// its 95 % interval, with the reference's paired verdict against that row), then the scoreboard (the reference's
// leads, ties and losses against each contender over every cell).
func Table(cards []*fieldlab.Scorecard, rows []Contender, o Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Competitive matrix — %s\n\n", fieldlab.Label)
	if len(cards) > 0 {
		sc := cards[0]
		fmt.Fprintf(&b, "Commit %s, %s, %d CPUs (%s), kernel %s. n = %d kept runs per cell (cap %d), inner TCP %s, bulk window %v, reconnect outage %v, %d pages per page run.\n\n",
			sc.Commit, sc.When.Format(time.RFC3339), sc.Machine.CPUs, sc.Machine.CPUModel, sc.Machine.Kernel,
			o.N, o.MaxRuns, o.Sender, o.Measure, o.Outage, o.PageLoads)
	}
	if o.N < fieldlab.MinRuns {
		fmt.Fprintf(&b, "**Smoke run (n = %d < %d): no figure here is a result.**\n\n", o.N, fieldlab.MinRuns)
	}
	b.WriteString("Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict " +
		"against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). " +
		"⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.\n\n")
	b.WriteString("A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).\n\n")
	b.WriteString("| Contender | Version |\n|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s |\n", r.Name, r.Version)
	}
	b.WriteString("\n")
	type tally struct{ lead, tie, loss, open int }
	score := map[string]*tally{}
	var order []string
	for _, sc := range cards {
		if len(sc.Cells) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s\n\n", sc.Cells[0].Path)
		b.WriteString("| Contender |")
		for _, c := range sc.Cells {
			fmt.Fprintf(&b, " %s (%s) |", column(c), c.Unit)
		}
		b.WriteString("\n|---|")
		b.WriteString(strings.Repeat("---|", len(sc.Cells)))
		b.WriteString("\n")
		// Rows line up by name: cells joined from two runs may list different rows, in different orders.
		var names []string
		ref := map[string]bool{}
		for _, c := range sc.Cells {
			for _, r := range c.Rows {
				if !slices.Contains(names, r.Protocol) {
					names = append(names, r.Protocol)
				}
				ref[r.Protocol] = ref[r.Protocol] || r.Reference
			}
		}
		for _, n := range names {
			name := n
			if ref[n] {
				name = "**" + name + "** (ref)"
			}
			fmt.Fprintf(&b, "| %s |", name)
			for _, c := range sc.Cells {
				k := slices.IndexFunc(c.Rows, func(r fieldlab.Row) bool { return r.Protocol == n })
				if k < 0 {
					b.WriteString(" — |")
					continue
				}
				r := c.Rows[k]
				mark, verdict := mark(c, r)
				if !r.Reference && verdict != "" {
					if _, ok := score[r.Protocol]; !ok {
						score[r.Protocol] = &tally{}
						order = append(order, r.Protocol)
					}
					t := score[r.Protocol]
					switch verdict {
					case "lead":
						t.lead++
					case "loss":
						t.loss++
					case "tie":
						t.tie++
					default:
						t.open++
					}
				}
				fmt.Fprintf(&b, " %s%s |", figure(r), mark)
			}
			b.WriteString("\n")
		}
		if lines := sessionLines(sc); len(lines) > 0 {
			b.WriteString("\nSessions (the Solomon or Rome client's report per run, over every cell of this path): " + strings.Join(lines, "; ") + "\n")
		}
		var notes []string
		for _, c := range sc.Cells {
			if i := strings.Index(c.Note, speed.NotComparable); i >= 0 {
				notes = append(notes, column(c)+": "+c.Note[i:])
			}
		}
		if len(notes) > 0 {
			b.WriteString("\n" + strings.Join(notes, "  \n") + "\n")
		}
		b.WriteString("\n")
	}
	if len(order) > 0 {
		b.WriteString("## Scoreboard: the reference against each contender, over every cell\n\n")
		b.WriteString("| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |\n|---|---|---|---|---|\n")
		for _, p := range order {
			t := score[p]
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d |\n", p, t.lead, t.tie, t.loss, t.open)
		}
		b.WriteString("\n")
	}
	b.WriteString("Method: " + Method + "\n")
	return b.String()
}

// column is the cell's measure: its name before the path.
// Contender is a row as the table's header lists it.
type Contender struct{ Name, Version string }

// contenders lists ps for the table.
func contenders(ps []speed.Protocol) []Contender {
	var out []Contender
	for _, p := range ps {
		c := Contender{Name: p.Name()}
		if x, ok := p.(speed.Versioner); ok {
			c.Version = x.Version()
		}
		out = append(out, c)
	}
	return out
}

func column(c fieldlab.Cell) string {
	if i := strings.Index(c.Name, ", "+c.Path); i > 0 {
		return c.Name[:i]
	}
	if i := strings.Index(c.Name, " ["); i > 0 {
		return c.Name[:i]
	}
	return c.Name
}

func figure(r fieldlab.Row) string {
	if r.NotRun != "" {
		return "not run"
	}
	s := r.Summary
	if s.N == 0 {
		return "no runs"
	}
	f := fmt.Sprintf("%s [%s, %s]", num(s.Mean), num(s.Lo), num(s.Hi))
	if n := r.Flagged(); n > 0 {
		f += fmt.Sprintf(" ⚑%d", n)
	}
	return f
}

// mark is the reference's verdict against r in c, as a mark and as the verdict word ("" for the reference itself).
func mark(c fieldlab.Cell, r fieldlab.Row) (string, string) {
	if r.Reference {
		return "", ""
	}
	for _, k := range c.Comparisons {
		if k.Other != r.Key {
			continue
		}
		switch {
		case k.Verdict == "lead":
			return " ▲", "lead"
		case k.Verdict == "loss":
			return " ▼", "loss"
		case k.Verdict == "tie":
			return " =", "tie"
		case strings.HasPrefix(k.Verdict, "other row fails"):
			return " ▲", "lead"
		case strings.HasPrefix(k.Verdict, "reference fails"):
			return " ▼", "loss"
		default:
			return " ·", "open"
		}
	}
	return " ·", "open"
}

func num(v float64) string {
	a := math.Abs(v)
	switch {
	case a >= 100:
		return fmt.Sprintf("%.0f", v)
	case a >= 10:
		return fmt.Sprintf("%.1f", v)
	default:
		return fmt.Sprintf("%.2f", v)
	}
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	_, _ = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

// sessionLines summarises the rows' Run.Session reports on one path: per row, how many runs had a 0-RTT session and
// which carriers and granted sets appeared, so a controller result can be told from a resume artefact.
func sessionLines(sc *fieldlab.Scorecard) []string {
	type agg struct {
		runs, early int
		seen        []string
	}
	by := map[string]*agg{}
	var order []string
	for _, c := range sc.Cells {
		for _, r := range c.Rows {
			for _, run := range r.Runs {
				if run.Session == "" {
					continue
				}
				a := by[r.Protocol]
				if a == nil {
					a = &agg{}
					by[r.Protocol] = a
					order = append(order, r.Protocol)
				}
				a.runs++
				if strings.Contains(run.Session, "early=true") {
					a.early++
				}
				for _, f := range strings.Fields(run.Session) {
					if (strings.HasPrefix(f, "carrier=") || strings.HasPrefix(f, "granted=")) && !slices.Contains(a.seen, f) {
						a.seen = append(a.seen, f)
					}
				}
			}
		}
	}
	var out []string
	for _, p := range order {
		a := by[p]
		out = append(out, fmt.Sprintf("%s: 0-RTT in %d of %d runs, %s", p, a.early, a.runs, strings.Join(a.seen, " ")))
	}
	return out
}
