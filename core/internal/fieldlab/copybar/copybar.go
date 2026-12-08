//go:build fieldlab && advlab

// Package copybar turns matrix scorecards into the copy bar's verdict per cell (docs/roadmap/handoff/2026-12-08/
// COPY-BAR.md): Cuven Rome's final row against the better Hysteria 2 row of each cell, and against today's Rome.
//
// Each comparison is paired by seed over the runs both rows kept (fieldlab.Run.Kept: flagged runs at their measured
// value), as the matrix's own verdicts are. The difference favours the first row when positive (lower is better is
// turned around), and is given relative to the second row's mean over the same pairs, with its 95 % interval
// (Student's t, fieldlab.Summarize). The verdicts:
//
//	lead         ≥ Lead (10 %) better, and the paired interval excludes zero
//	lead <10 %   between Tie (5 %) and Lead better, interval excluding zero: not a clear lead, not a tie
//	tie          within Tie (5 %), or the interval includes zero
//	behind       ≥ Tie (5 %) worse, and the interval excludes zero
//	n/a          fewer than MinPairs pairs, a row missing or not run
//
// A row that fails on the path (fieldlab.Row.FailsOnPath) loses to one that does not. The better Hysteria 2 row of a
// cell is the one with the better mean among the rival rows that ran and do not fail there.
package copybar

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// Options name the rows and the thresholds.
type Options struct {
	// Rome is the row judged (the final row, "Rome-all"); Base today's Rome ("Rome"), compared with Rome when
	// present; Rivals the rows whose better one is the reference (Hysteria 2 with BBR and with Brutal).
	Rome, Base string
	Rivals     []string
	// Lead and Tie are the relative thresholds (0.10, 0.05); MinPairs the fewest pairs for a verdict (10).
	Lead, Tie float64
	MinPairs  int
}

// Defaults are the copy bar's.
func Defaults() Options {
	return Options{Rome: "Rome-all", Base: "Rome", Rivals: []string{"hysteria2-bbr", "hysteria2-brutal"},
		Lead: 0.10, Tie: 0.05, MinPairs: fieldlab.MinRuns}
}

// Verdict is one row against another in one cell.
type Verdict struct {
	Other string `json:"other"` // the row compared with ("" when none)
	// Mean and OtherMean are the rows' means over all their kept runs.
	Mean, OtherMean float64
	Pairs           int
	// Rel is the paired mean difference as a fraction of the other row's mean over the pairs (positive: better);
	// RelLo and RelHi its 95 % interval.
	Rel, RelLo, RelHi float64
	Verdict           string
}

// Line is one cell's verdicts.
type Line struct {
	Cell, Path, Unit string
	HigherIsBetter   bool
	VsRival, VsBase  Verdict
}

// Kind is the verdict's class: "lead", "lead <10 %", "tie", "behind" or "n/a".
func (v Verdict) Kind() string {
	k, _, _ := strings.Cut(v.Verdict, " (")
	return k
}

func findRow(c fieldlab.Cell, name string) (fieldlab.Row, bool) {
	i := slices.IndexFunc(c.Rows, func(r fieldlab.Row) bool { return r.Protocol == name || r.Key == name })
	if i < 0 {
		return fieldlab.Row{}, false
	}
	return c.Rows[i], true
}

func ran(r fieldlab.Row) bool { return r.NotRun == "" && r.Summary.N > 0 }

// better reports whether mean a is better than b in c.
func better(c fieldlab.Cell, a, b float64) bool {
	if c.HigherIsBetter {
		return a > b
	}
	return a < b
}

// Compare judges row a against row b in cell c.
func Compare(c fieldlab.Cell, a, b fieldlab.Row, o Options) Verdict {
	v := Verdict{Other: b.Protocol, Mean: a.Summary.Mean, OtherMean: b.Summary.Mean}
	if !ran(a) || !ran(b) {
		v.Verdict = "n/a (not run)"
		return v
	}
	aDead, aWhy := a.FailsOnPath()
	bDead, bWhy := b.FailsOnPath()
	switch {
	case aDead && bDead:
		v.Verdict = "n/a (both fail on the path)"
		return v
	case aDead:
		v.Verdict = "behind (fails on the path: " + aWhy + ")"
		return v
	case bDead:
		v.Verdict = "lead (" + b.Protocol + " fails on the path: " + bWhy + ")"
		return v
	}
	values := map[uint64]float64{}
	for _, r := range b.Runs {
		if r.Kept() {
			values[r.Seed] = r.Value
		}
	}
	var diffs []float64
	var base float64
	for _, r := range a.Runs {
		ov, ok := values[r.Seed]
		if !r.Kept() || !ok {
			continue
		}
		d := r.Value - ov
		if !c.HigherIsBetter {
			d = -d
		}
		diffs = append(diffs, d)
		base += ov
	}
	v.Pairs = len(diffs)
	if v.Pairs == 0 || base == 0 {
		v.Verdict = fmt.Sprintf("n/a (%d pairs)", v.Pairs)
		return v
	}
	s := fieldlab.Summarize(diffs)
	den := math.Abs(base / float64(v.Pairs))
	v.Rel, v.RelLo, v.RelHi = s.Mean/den, s.Lo/den, s.Hi/den
	if v.Pairs < 2 { // no interval from one pair
		v.RelLo, v.RelHi = math.Inf(-1), math.Inf(1)
	}
	switch {
	case v.Pairs < o.MinPairs:
		v.Verdict = fmt.Sprintf("n/a (%d pairs < %d)", v.Pairs, o.MinPairs)
	case v.RelLo > 0 && v.Rel >= o.Lead:
		v.Verdict = "lead"
	case v.RelHi < 0 && v.Rel <= -o.Tie:
		v.Verdict = "behind"
	case v.RelLo > 0 && v.Rel >= o.Tie:
		v.Verdict = "lead <10 %"
	default:
		v.Verdict = "tie"
	}
	return v
}

// Judge gives each cell of the scorecards its line: o.Rome against the better rival, and against o.Base. Cells
// without o.Rome are left out.
func Judge(cards []*fieldlab.Scorecard, o Options) []Line {
	var out []Line
	for _, sc := range cards {
		for _, c := range sc.Cells {
			rome, ok := findRow(c, o.Rome)
			if !ok {
				continue
			}
			l := Line{Cell: c.Name, Path: c.Path, Unit: c.Unit, HigherIsBetter: c.HigherIsBetter}
			var best *fieldlab.Row
			for _, name := range o.Rivals {
				r, ok := findRow(c, name)
				if !ok || !ran(r) {
					continue
				}
				if dead, _ := r.FailsOnPath(); dead {
					continue
				}
				if best == nil || better(c, r.Summary.Mean, best.Summary.Mean) {
					best = &r
				}
			}
			switch {
			case best != nil:
				l.VsRival = Compare(c, rome, *best, o)
			default:
				// Every rival fails or did not run: a lead when one ran and failed, n/a otherwise.
				l.VsRival = Verdict{Mean: rome.Summary.Mean, Verdict: "n/a (no rival row)"}
				for _, name := range o.Rivals {
					if r, ok := findRow(c, name); ok && ran(r) {
						l.VsRival = Compare(c, rome, r, o)
						break
					}
				}
			}
			switch base, ok := findRow(c, o.Base); {
			case o.Base == o.Rome:
				l.VsBase = Verdict{Verdict: "n/a (the judged row)"}
			case ok:
				l.VsBase = Compare(c, rome, base, o)
			default:
				l.VsBase = Verdict{Verdict: "n/a (no " + o.Base + " row)"}
			}
			out = append(out, l)
		}
	}
	return out
}

// Tally counts the verdicts against the rival.
type Tally struct {
	Lead, SmallLead, Tie, Behind, NA int
}

// Run is the cells with a verdict (both rows ran with enough pairs).
func (t Tally) Run() int { return t.Lead + t.SmallLead + t.Tie + t.Behind }

// Met is the copy bar over every comparable cell, resource cells included: no cell behind, and a clear lead in a
// majority of the cells both ran.
func (t Tally) Met() bool { return t.Behind == 0 && t.Run() > 0 && 2*t.Lead > t.Run() }

// Count tallies lines' verdicts against the rival.
func Count(lines []Line) Tally {
	var t Tally
	for _, l := range lines {
		switch l.VsRival.Kind() {
		case "lead":
			t.Lead++
		case "lead <10 %":
			t.SmallLead++
		case "tie":
			t.Tie++
		case "behind":
			t.Behind++
		default:
			t.NA++
		}
	}
	return t
}

// Load reads the matrix scorecards (matrix-<path>.json, not the partial ones) of one or more OUT directories, in
// path order by file name within each; cells of the same name in two directories are joined row by row (a row that
// ran in both is refused, as cuven-matrix -merge does).
func Load(dirs ...string) ([]*fieldlab.Scorecard, error) {
	var cards []*fieldlab.Scorecard
	cells := map[string]*fieldlab.Cell{}
	for _, d := range dirs {
		files, err := filepath.Glob(filepath.Join(d, "matrix-*.json"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
		for _, f := range files {
			if strings.HasSuffix(f, ".partial.json") {
				continue
			}
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			var sc fieldlab.Scorecard
			if err := json.Unmarshal(data, &sc); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			var keep []fieldlab.Cell
			for _, c := range sc.Cells {
				prev := cells[c.Name]
				if prev == nil {
					keep = append(keep, c)
					continue
				}
				for _, r := range c.Rows {
					j := slices.IndexFunc(prev.Rows, func(q fieldlab.Row) bool { return q.Protocol == r.Protocol })
					switch {
					case j < 0:
						prev.Rows = append(prev.Rows, r)
					case !ran(prev.Rows[j]):
						prev.Rows[j] = r
					case !ran(r):
					default:
						return nil, fmt.Errorf("cell %q: row %s ran in more than one directory", c.Name, r.Protocol)
					}
				}
			}
			sc.Cells = keep
			cards = append(cards, &sc)
			for i := range sc.Cells {
				cells[sc.Cells[i].Name] = &sc.Cells[i]
			}
		}
	}
	if len(cards) == 0 {
		return nil, fmt.Errorf("no matrix-*.json in %s", strings.Join(dirs, ", "))
	}
	for _, sc := range cards {
		for i := range sc.Cells {
			for j := range sc.Cells[i].Rows {
				sc.Cells[i].Rows[j].Finish()
			}
		}
	}
	return cards, nil
}

func pct(x float64) string {
	if math.IsInf(x, 0) || math.IsNaN(x) {
		return "?"
	}
	return fmt.Sprintf("%+.1f %%", 100*x)
}

func cellText(v Verdict) string {
	if v.Pairs == 0 {
		return "—"
	}
	return fmt.Sprintf("%s [%s, %s] (n=%d)", pct(v.Rel), pct(v.RelLo), pct(v.RelHi), v.Pairs)
}

// Resource reports whether a cell is a resource cell (CPU and memory per side, the connect's launch to ready). They
// count in the tally like every comparable cell (the owner's rule); Markdown lists them in a section of their own.
func Resource(cell string) bool {
	for _, p := range []string{"client CPU", "server CPU", "client peak memory", "server peak memory"} {
		if strings.HasPrefix(cell, p) {
			return true
		}
	}
	return strings.Contains(cell, "launch to ready")
}

// Markdown is the tally over every cell, then the verdicts in two sections: speed and latency, and resources.
func Markdown(lines []Line, o Options) string {
	var b strings.Builder
	t := Count(lines)
	fmt.Fprintf(&b, "# Copy bar: %s against the better of %s\n\n", o.Rome, strings.Join(o.Rivals, " and "))
	fmt.Fprintf(&b, "Paired by seed over the kept runs; the difference is %s's advantage relative to the other row, with its 95 %% interval. "+
		"lead: ≥ %.0f %% and the interval excludes 0; tie: within %.0f %% or the interval includes 0; behind: ≥ %.0f %% worse and the interval excludes 0; "+
		"n/a below %d pairs.\n\n", o.Rome, 100*o.Lead, 100*o.Tie, 100*o.Tie, o.MinPairs)
	verdict := "NOT MET"
	if t.Met() {
		verdict = "MET"
	}
	fmt.Fprintf(&b, "**Copy bar %s:** %d lead, %d lead <10 %%, %d tie, %d behind, %d n/a (of %d cells, resource cells included; a clear lead in %d of the %d cells both ran, no cell behind needed).\n\n",
		verdict, t.Lead, t.SmallLead, t.Tie, t.Behind, t.NA, len(lines), t.Lead, t.Run())
	var speedLines, resLines []Line
	for _, l := range lines {
		if Resource(l.Cell) {
			resLines = append(resLines, l)
		} else {
			speedLines = append(speedLines, l)
		}
	}
	section := func(title string, ls []Line) {
		st := Count(ls)
		fmt.Fprintf(&b, "## %s\n\n%d lead, %d lead <10 %%, %d tie, %d behind, %d n/a.\n\n", title, st.Lead, st.SmallLead, st.Tie, st.Behind, st.NA)
		fmt.Fprintf(&b, "| Cell | Unit | %s | Better HY2 (mean) | vs better HY2 | Verdict | vs %s | Verdict |\n|---|---|---|---|---|---|---|---|\n", o.Rome, o.Base)
		for _, l := range ls {
			rival := "—"
			if l.VsRival.Other != "" {
				rival = fmt.Sprintf("%s (%.4g)", l.VsRival.Other, l.VsRival.OtherMean)
			}
			fmt.Fprintf(&b, "| %s | %s | %.4g | %s | %s | %s | %s | %s |\n", l.Cell, l.Unit, l.VsRival.Mean, rival,
				cellText(l.VsRival), l.VsRival.Verdict, cellText(l.VsBase), l.VsBase.Verdict)
		}
		b.WriteString("\n")
	}
	section("Speed and latency cells", speedLines)
	section("Resource cells (CPU, memory, launch to ready): counted in the tally above", resLines)
	return b.String()
}
