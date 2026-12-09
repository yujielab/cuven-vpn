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
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/seq"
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
	// Strict is Solomon's bar (docs/branches/SOLOMON.md, owner 12/9): every cell must lead; a tie or a lead under
	// Lead fails it, except in a capped cell (Caps), where both sides are at a physical limit and the cell is
	// "at limit + secondary metric".
	Strict bool
	Caps   []Cap
	// Limits also caps, under the strict bar, every tied cell whose measure has a computable limit on its path
	// (Limit) when both rows are within LimitBand of it: listed for a person to confirm.
	Limits bool
	// Aliases name rows of other harnesses by a matrix row's name (core/wg's paced cost cell: "Solomon HTTPS/3"
	// stands for "Solomon all", "wireguard-go (bare)" for wireguard).
	Aliases map[string]string
}

// Cap is a cell where both sides are at a physical limit: Match picks it by name (and, when Rival is set, only when
// that is the better rival), Secondary is the metric Solomon must lead on instead.
type Cap struct {
	Name, Secondary string
	Match           func(cell string) bool
	Rival           string
}

func hasAll(subs ...string) func(string) bool {
	return func(cell string) bool {
		for _, s := range subs {
			if !strings.Contains(cell, s) {
				return false
			}
		}
		return true
	}
}

// SolomonCaps are the five capped cells of docs/branches/SOLOMON.md with their secondary metrics.
var SolomonCaps = []Cap{
	{Name: "warm connect", Secondary: "recovery after an outage (reconnect cells)", Match: func(c string) bool { return strings.HasPrefix(c, "connect, warm, ") }},
	{Name: "clean page load", Secondary: "page load on the lossy and high-RTT paths", Match: func(c string) bool { return strings.HasPrefix(c, "page load") && strings.Contains(c, ", clean: ") }},
	{Name: "clean bulk TCP", Secondary: "queueing delay (working latency) and CPU at the same throughput", Match: func(c string) bool { return strings.HasPrefix(c, "bulk download, clean: ") }},
	{Name: "3 % loss upload", Secondary: "queueing delay and wasted wire bytes", Match: func(c string) bool { return strings.HasPrefix(c, "bulk upload") && strings.Contains(c, ", 3 % loss: ") }},
	{Name: "upload CPU against WireGuard", Secondary: "CPU against the obfuscated rivals", Match: hasAll("CPU per GB", "upload"), Rival: "wireguard"},
}

// Solomon is Solomon's bar: "Solomon all" against the best of its rivals, every cell a lead or capped.
func Solomon() Options {
	o := Defaults()
	o.Rome, o.Base = "Solomon all", "Solomon 标准" // speed.Solomon.Name of final.sh's rows "all" and "标准"
	o.Rivals = []string{"hysteria2-bbr", "hysteria2-brutal", "tuic-v5", "wireguard", "vless-reality-vision", "naive"}
	o.Strict, o.Caps, o.Limits = true, SolomonCaps, true
	o.Aliases = map[string]string{"Solomon HTTPS/3": "Solomon all", "wireguard-go (bare)": "wireguard",
		"hysteria2 (app/v2.14.0 processes, BBR)": "hysteria2-bbr"}
	return o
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
	// Cap is the capped cell's name and Secondary its secondary metric, when the cell is capped.
	Cap, Secondary string
}

// Kind is the verdict's class: "lead", "lead <10 %", "tie", "behind" or "n/a".
func (v Verdict) Kind() string {
	k, _, _ := strings.Cut(v.Verdict, " (")
	return k
}

func findRow(c fieldlab.Cell, name string, aliases map[string]string) (fieldlab.Row, bool) {
	i := slices.IndexFunc(c.Rows, func(r fieldlab.Row) bool {
		return r.Protocol == name || r.Key == name || aliases[r.Protocol] == name
	})
	if i < 0 {
		return fieldlab.Row{}, false
	}
	r := c.Rows[i]
	r.Protocol = name
	return r, true
}

// pairKey is a run's pairing key: its seed, or its index when the row's runs carry no seeds (core/wg's paced cost
// cell interleaves its rows by run index).
func pairKey(r fieldlab.Run, byIndex bool) uint64 {
	if byIndex {
		return uint64(r.Index)
	}
	return r.Seed
}

func seedless(rows ...fieldlab.Row) bool {
	for _, row := range rows {
		for _, r := range row.Runs {
			if r.Seed != 0 {
				return false
			}
		}
	}
	return true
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
	if q := a.Sequential; q != nil {
		if v, ok := sequential(a, b, q, o); ok {
			return v
		}
	}
	byIndex := seedless(a, b)
	values := map[uint64]float64{}
	for _, r := range b.Runs {
		if r.Kept() {
			values[pairKey(r, byIndex)] = r.Value
		}
	}
	var diffs []float64
	var base float64
	for _, r := range a.Runs {
		ov, ok := values[pairKey(r, byIndex)]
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
	case v.RelLo > 0 && v.Rel >= o.Lead && o.Strict:
		v.Verdict = "wide lead"
	case v.RelLo > 0 && v.Rel >= o.Lead:
		v.Verdict = "lead"
	case v.RelHi < 0 && v.Rel <= -o.Tie:
		v.Verdict = "behind"
	case v.RelLo > 0 && v.Rel >= o.Tie && o.Strict:
		v.Verdict = "lead" // Solomon's bar: ≥ 5 % with the interval excluding 0 is a lead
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
			rome, ok := findRow(c, o.Rome, o.Aliases)
			if !ok {
				continue
			}
			l := Line{Cell: c.Name, Path: c.Path, Unit: c.Unit, HigherIsBetter: c.HigherIsBetter}
			var best *fieldlab.Row
			for _, name := range o.Rivals {
				r, ok := findRow(c, name, o.Aliases)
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
					if r, ok := findRow(c, name, o.Aliases); ok && ran(r) {
						l.VsRival = Compare(c, rome, r, o)
						break
					}
				}
			}
			for _, cp := range o.Caps {
				if cp.Match(c.Name) && (cp.Rival == "" || l.VsRival.Other == cp.Rival) {
					l.Cap, l.Secondary = cp.Name, cp.Secondary
					if k := l.VsRival.Kind(); o.Strict && k == "tie" {
						l.VsRival.Verdict = AtLimit + " (" + cp.Secondary + "; " + l.VsRival.Verdict + ")"
					}
					break
				}
			}
			// A cell at a computable limit for both rows (the owner's rule, 12/9): never passed silently, it is listed
			// for a person to confirm and name its secondary metric.
			if limit, unit, ok := Limit(c.Name, c.Unit); ok && o.Limits && o.Strict && l.Cap == "" && l.VsRival.Kind() == "tie" &&
				near(l.VsRival.Mean, limit) && near(l.VsRival.OtherMean, limit) {
				l.Cap, l.Secondary = ComputedCap, "(to be named)"
				l.VsRival.Verdict = fmt.Sprintf("%s (limit %.4g %s, both within %.0f %%; %s)", AtLimit, limit, unit, 100*LimitBand, l.VsRival.Verdict)
			}
			switch base, ok := findRow(c, o.Base, o.Aliases); {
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

// ComputedCap names a cell capped by Limit rather than by name; LimitBand is how close to the limit both rows must
// be.
const (
	ComputedCap = "at limit (computed)"
	LimitBand   = 0.02
)

func near(v, limit float64) bool { return limit > 0 && math.Abs(v-limit)/limit <= LimitBand }

// pathLimits are the matrix's paths (speed.MatrixPaths, by the start of their names): the bottleneck rate in
// Mbit/s and the RTT in ms. The emulator drops a lossy path's packets before its bottleneck (emulate.Link.Process:
// loss, then policers, then the rate), so the goodput limit is the line rate itself, not (1−p) of it.
var pathLimits = []struct {
	name      string
	mbit, rtt float64
}{
	{"clean: 20 Mbit/s 80 ms", 20, 80}, {"1 % loss: 20 Mbit/s 80 ms", 20, 80}, {"3 % loss: 20 Mbit/s 80 ms", 20, 80},
	{"10 % loss: 20 Mbit/s 80 ms", 20, 80}, {"150 ms RTT: 20 Mbit/s", 20, 150}, {"300 ms RTT: 20 Mbit/s", 20, 300},
	{"policed: 10 Mbit/s policer", 10, 80}, {"bloated: 1 s FIFO, 20 Mbit/s 80 ms", 20, 80},
	{"UDP blocked: 20 Mbit/s 80 ms", 20, 80},
}

// Limit is a cell's computable limit, when its measure has one on its path: bulk download and upload goodput (Mbit/s)
// at the path's line rate, and the connect cells (ms) at one RTT.
func Limit(cell, unit string) (float64, string, bool) {
	for _, p := range pathLimits {
		if !strings.Contains(cell, ", "+p.name) {
			continue
		}
		switch {
		case (strings.HasPrefix(cell, "bulk download, ") || strings.HasPrefix(cell, "bulk upload")) && unit == "Mbit/s":
			return p.mbit, "Mbit/s", true
		case strings.HasPrefix(cell, "connect, ") && unit == "ms":
			return p.rtt, "ms", true
		}
		return 0, "", false
	}
	return 0, "", false
}

// AtLimit is a capped cell's verdict under the strict bar when it is not a lead: met only if the judged row is at
// the cell's physical limit and leads on the secondary metric, which a person checks.
const AtLimit = "at limit + secondary metric"

// Tally counts the verdicts against the rival.
type Tally struct {
	Lead, SmallLead, Tie, Behind, NA, Capped int
	// Wide counts the leads of 10 % or more under the strict bar (also in Lead).
	Wide int
}

// Run is the cells with a verdict (both rows ran with enough pairs).
func (t Tally) Run() int { return t.Lead + t.SmallLead + t.Tie + t.Behind + t.Capped }

// MetStrict is Solomon's bar: every cell with a verdict leads, or is capped (at limit + secondary metric); n/a cells
// are listed for review and do not count.
func (t Tally) MetStrict() bool {
	return t.Tie == 0 && t.SmallLead == 0 && t.Behind == 0 && t.Lead+t.Capped > 0
}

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
		case "wide lead":
			t.Lead++
			t.Wide++
		case "lead <10 %":
			t.SmallLead++
		case "tie":
			t.Tie++
		case "behind":
			t.Behind++
		case AtLimit:
			t.Capped++
		default:
			t.NA++
		}
	}
	return t
}

// Load reads the matrix scorecards (matrix-<path>.json, not the partial ones, and core/wg's cost-cell.json when
// present) of one or more OUT directories, in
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
		if _, err := os.Stat(filepath.Join(d, "cost-cell.json")); err == nil {
			files = append(files, filepath.Join(d, "cost-cell.json")) // core/wg's paced cost cell (Aliases name its rows)
		}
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
	if (!o.Strict && t.Met()) || (o.Strict && t.MetStrict()) {
		verdict = "MET"
	}
	if o.Strict {
		if verdict == "MET" && t.Capped > 0 {
			verdict = fmt.Sprintf("MET, pending a person's confirmation of %d capped cells", t.Capped)
		}
		fmt.Fprintf(&b, "**Copy bar %s** (every cell must lead: ≥ %.0f %% with the paired interval excluding 0, a wide lead from %.0f %%; a tie or a cell behind fails, except a capped cell at its limit): %d lead (%d wide), %d %s, %d tie, %d behind, %d n/a for review (of %d cells, resource cells included).\n\n",
			verdict, 100*o.Tie, 100*o.Lead, t.Lead, t.Wide, t.Capped, AtLimit, t.Tie, t.Behind, t.NA, len(lines))
		fmt.Fprintf(&b, "## Capped cells (%s)\n\nBoth sides are at a physical limit. A capped cell is met when %s reaches the limit and leads on its secondary metric; the secondary metrics' own cells are in the tables below.\n\n| Capped cell | Secondary metric | Cell | Verdict against the better rival |\n|---|---|---|---|\n", AtLimit, o.Rome)
		for _, cp := range o.Caps {
			found := false
			for _, l := range lines {
				if l.Cap == cp.Name {
					found = true
					fmt.Fprintf(&b, "| %s | %s | %s | %s %s |\n", cp.Name, cp.Secondary, l.Cell, cellText(l.VsRival), l.VsRival.Verdict)
				}
			}
			if !found {
				fmt.Fprintf(&b, "| %s | %s | (not measured) | — |\n", cp.Name, cp.Secondary)
			}
		}
		for _, l := range lines {
			if l.Cap == ComputedCap {
				fmt.Fprintf(&b, "| %s | secondary metric: %s | %s | %s %s |\n", ComputedCap, l.Secondary, l.Cell, cellText(l.VsRival), l.VsRival.Verdict)
			}
		}
		b.WriteString("\n")
	} else {
		fmt.Fprintf(&b, "**Copy bar %s:** %d lead, %d lead <10 %%, %d tie, %d behind, %d n/a (of %d cells, resource cells included; a clear lead in %d of the %d cells both ran, no cell behind needed).\n\n",
			verdict, t.Lead, t.SmallLead, t.Tie, t.Behind, t.NA, len(lines), t.Lead, t.Run())
	}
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
		fmt.Fprintf(&b, "| Cell | Unit | %s | Best rival (mean) | vs the best rival | Verdict | vs %s | Verdict |\n|---|---|---|---|---|---|---|---|\n", o.Rome, o.Base)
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

// sequential is the verdict of an adaptive-n row (matrix -adaptive-pair) against b, from its group-sequential record:
// the record's comparison with b at the deciding look (the interval at that look's level), and the bar's decision.
// ok is false when the record has no comparison with b (b is not one of the row's rivals, e.g. today's row).
func sequential(a, b fieldlab.Row, q *fieldlab.Sequential, o Options) (Verdict, bool) {
	i := slices.IndexFunc(q.Against, func(c seq.Comparison) bool { return c.Rival == b.Protocol })
	if i < 0 && !strings.HasPrefix(q.Verdict, "behind (fails") {
		return Verdict{}, false
	}
	v := Verdict{Other: b.Protocol, Mean: a.Summary.Mean, OtherMean: b.Summary.Mean}
	alpha := 0.0
	if i >= 0 {
		c := q.Against[i]
		v.Pairs, v.Rel, v.RelLo, v.RelHi, alpha = c.Pairs, c.Rel, c.Lo, c.Hi, c.Alpha
	}
	lead := func() string {
		switch {
		case v.Rel >= o.Lead && o.Strict:
			return "wide lead"
		case v.Rel >= o.Lead, o.Strict:
			return "lead"
		}
		return "lead <10 %"
	}
	var k string
	switch {
	case q.Verdict == "lead":
		k = lead()
	case q.Verdict == "not behind" && i >= 0 && q.Against[i].Outcome == "lead":
		k = lead()
	case q.Verdict == "behind", strings.HasPrefix(q.Verdict, "behind ("):
		k = "behind"
	case q.Verdict == "not a lead", q.Verdict == "not behind":
		k = "tie"
	default:
		k = "n/a"
	}
	v.Verdict = fmt.Sprintf("%s (sequential: %s at n=%d, one-sided α %.3g)", k, q.Verdict, q.N, alpha)
	return v, true
}
