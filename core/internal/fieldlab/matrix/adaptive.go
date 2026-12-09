//go:build fieldlab && advlab && linux

package matrix

import (
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/seq"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// Adaptive is the own-row run's adaptive n (package seq): each own row a copy bar judges runs one run index at a
// time, exactly as a whole cell would (speed.AtIndex: the same seed, retries and measurement), and stops at a look
// once the bar's question is decided against the rivals' saved runs, paired by seed. Nothing about how a run is
// measured changes; only how many runs a cell gets.
//
//   - Smooth measures (SmoothMeasures) use seq.Default: looks at 4, 6, 8 and 10 kept runs, the saved rivals' n.
//   - The cells in Extend ("measure@path") use ExtendedDesign for the rows in ExtendRows: looks at 10, 30, 45 and 60.
//     Past the rivals' saved runs, the open rivals (at most TopUpMax per cell, the closest first) are measured in
//     this job at the own row's indices, so every pair shares a seed; their runs are kept in the own row's record
//     (fieldlab.Sequential.TopUps), and the saved rival rows stay as they are.
//   - Every other cell runs to n as before.
type Adaptive struct {
	// Pair are the rivals' saved OUT directories (matrix-<path>.json each).
	Pair       []string
	Extend     []string
	ExtendRows []string
	TopUpMax   int

	saved map[string]map[string]map[string]fieldlab.Row // path key → cell → rival → row
	// newRival makes a top-up rival's row (tests); nil: the pinned binary in Options.Bin.
	newRival func(name string) (speed.Protocol, error)
}

// SmoothMeasures are the measures whose per-run differences are smooth enough for looks before 10 runs (goodput,
// CPU and memory, latency under load, inner HTTP/3). Connect, reconnect, page loads, real-time UDP and block
// recovery carry rare large tails (a lost handshake packet's PTO), which a t interval over a few runs does not see:
// they keep n = 10 unless extended.
var SmoothMeasures = []string{"down", "up", "cost", "rpm", "rpm-up", "h3"}

// ExtendedDesign is the design of an extended cell (Solomon connect2 §6: warm connect and reconnect at loss need
// n ≈ 60 for power): the first look at the saved n, then 30, 45 and 60.
var ExtendedDesign = seq.Design{Looks: []int{10, 30, 45, 60}, Alpha: 0.025, Interim: 0.001, Margin: 0.05}

// DefaultExtend are the cells Solomon connect2 named, for "Solomon all" against its closest rival.
var DefaultExtend = []string{"connect@loss3", "connect@loss10", "reconnect@loss3", "reconnect@loss10"}

// BarFor is the copy bar that judges an own row, and the rivals it is judged against (nil: every rival).
func BarFor(name string) (seq.Bar, []string) {
	switch name {
	case "Rome-all", "Rome":
		return seq.Rome, []string{string(configs.Hysteria2BBR), string(configs.Hysteria2Brutal)}
	case "Solomon all", "Solomon 标准", "Solomon 智能 all":
		return seq.Solomon, nil
	}
	return "", nil
}

// String is the adaptive design as settings.json records it (the directories' paths left out: they differ by host).
func (a *Adaptive) String() string {
	if a == nil {
		return ""
	}
	return fmt.Sprintf("seq: smooth %v looks %v; extended %v looks %v for %v, top-ups ≤ %d; alpha %.3g one-sided, interim %.3g; %d rival directories",
		SmoothMeasures, seq.Default.Looks, a.Extend, ExtendedDesign.Looks, a.ExtendRows, a.TopUpMax, seq.Default.Alpha, seq.Default.Interim, len(a.Pair))
}

func (a *Adaptive) design(measure, pathKey, row string) (seq.Design, bool) {
	if a == nil {
		return seq.Design{}, false
	}
	if bar, _ := BarFor(row); bar == "" {
		return seq.Design{}, false
	}
	if slices.Contains(a.Extend, measure+"@"+pathKey) && slices.Contains(a.ExtendRows, row) {
		return ExtendedDesign, true
	}
	if slices.Contains(SmoothMeasures, measure) {
		return seq.Default, true
	}
	return seq.Design{}, false
}

// load reads the saved rival rows of a path from every Pair directory.
func (a *Adaptive) load(key string) (map[string]map[string]fieldlab.Row, error) {
	if a.saved == nil {
		a.saved = map[string]map[string]map[string]fieldlab.Row{}
	}
	if m, ok := a.saved[key]; ok {
		return m, nil
	}
	m := map[string]map[string]fieldlab.Row{}
	for _, d := range a.Pair {
		sc, err := readCard(filepath.Join(d, "matrix-"+key+".json"))
		if err != nil {
			continue // that directory ran other paths
		}
		for _, c := range sc.Cells {
			if m[c.Name] == nil {
				m[c.Name] = map[string]fieldlab.Row{}
			}
			for _, r := range c.Rows {
				if _, dup := m[c.Name][r.Protocol]; dup {
					return nil, fmt.Errorf("%s: %s / %s saved in two directories", d, c.Name, r.Protocol)
				}
				m[c.Name][r.Protocol] = r
			}
		}
	}
	a.saved[key] = m
	return m, nil
}

func keptRuns(r fieldlab.Row) int {
	n := 0
	for _, run := range r.Runs {
		if run.Kept() {
			n++
		}
	}
	return n
}

// pairs is the own row's paired differences against each rival of the cell (saved runs plus top-ups), oriented so
// that positive means the own row is better; rivals that fail on the path or did not run are left out (the copy bar
// counts a failing rival as a lead).
func pairs(c fieldlab.Cell, own fieldlab.Row, saved map[string]fieldlab.Row, topups map[string][]fieldlab.Run, rivals []string) []seq.Pairs {
	names := rivals
	if names == nil {
		for n := range saved {
			names = append(names, n)
		}
		sort.Strings(names)
	}
	var out []seq.Pairs
	for _, n := range names {
		rv, ok := saved[n]
		if !ok || rv.NotRun != "" {
			continue
		}
		rv.Runs = append(slices.Clone(rv.Runs), topups[n]...)
		if dead, _ := rv.FailsOnPath(); dead || keptRuns(rv) == 0 {
			continue
		}
		values := map[uint64]float64{}
		for _, r := range rv.Runs {
			if r.Kept() {
				values[r.Seed] = r.Value
			}
		}
		p := seq.Pairs{Rival: n}
		var base float64
		for _, r := range own.Runs {
			v, ok := values[r.Seed]
			if !r.Kept() || !ok {
				continue
			}
			d := r.Value - v
			if !c.HigherIsBetter {
				d = -d
			}
			p.Diffs = append(p.Diffs, d)
			base += v
		}
		if len(p.Diffs) > 0 {
			p.Den = base / float64(len(p.Diffs))
		}
		out = append(out, p)
	}
	return out
}

// run measures row for one measure on mp adaptively (design d, bar) and returns its cells, each own row carrying
// its Sequential record. cells is the measure's cell function. A cell without saved rival data falls back to n
// (Options.N) runs and no record.
func (a *Adaptive) run(o Options, mp speed.MatrixPath, measure string, row speed.Protocol, d seq.Design,
	cells func([]speed.Protocol) []fieldlab.Cell) ([]fieldlab.Cell, error) {
	bar, barRivals := BarFor(row.Name())
	saved, err := a.load(mp.Key)
	if err != nil {
		return nil, err
	}
	topUp := d.Cap() > o.N
	var own []fieldlab.Cell
	topups := map[string]map[string][]fieldlab.Run{} // cell → rival → runs
	records := map[string]*fieldlab.Sequential{}
	protos := map[string]speed.Protocol{}
	started := map[string]bool{}
	var open []string
	at := func(p speed.Protocol, i int) []fieldlab.Cell {
		var cs []fieldlab.Cell
		speed.AtIndex(i, !started[p.Name()], func() { cs = cells([]speed.Protocol{p}) })
		started[p.Name()] = true
		return cs
	}
	minKept := func() int {
		if len(own) == 0 {
			return 0
		}
		n := -1
		for _, c := range own {
			if k := keptRuns(c.Rows[0]); n < 0 || k < n {
				n = k
			}
		}
		return n
	}
	// maxSaved is a rival's highest saved run index in this measure's cells (top-ups start past it).
	maxSaved := func(r string) int {
		m := -1
		for _, c := range own {
			for _, run := range saved[c.Name][r].Runs {
				m = max(m, run.Index)
			}
		}
		return m
	}
	proto := func(r string) (speed.Protocol, error) {
		if p, ok := protos[r]; ok {
			return p, nil
		}
		if a.newRival != nil {
			return a.newRival(r)
		}
		if err := speedrows.Available(configs.Protocol(r), o.Bin); err != nil {
			return nil, fmt.Errorf("top-up rival %s: %w (build-rivals.sh)", r, err)
		}
		protos[r] = speedrows.Rival{Protocol: configs.Protocol(r), Bin: o.Bin, Scale: 1}
		return protos[r], nil
	}
	idx, maxIndex := 0, 3*d.Cap()
	step := func() error {
		cs := at(row, idx)
		for _, c := range cs {
			j := slices.IndexFunc(own, func(p fieldlab.Cell) bool { return p.Name == c.Name })
			if j < 0 {
				own = append(own, c)
				continue
			}
			own[j].Rows[0].Runs = append(own[j].Rows[0].Runs, c.Rows[0].Runs...)
		}
		for _, r := range open {
			if !topUp || idx <= maxSaved(r) {
				continue
			}
			p, err := proto(r)
			if err != nil {
				return err
			}
			for _, c := range at(p, idx) {
				if topups[c.Name] == nil {
					topups[c.Name] = map[string][]fieldlab.Run{}
				}
				topups[c.Name][r] = append(topups[c.Name][r], c.Rows[0].Runs...)
			}
		}
		idx++
		return nil
	}
	fixed := false
	for k, look := range d.Looks {
		for minKept() < look && idx < maxIndex {
			if err := step(); err != nil {
				return nil, err
			}
			if own[0].Rows[0].NotRun != "" {
				return own, nil // the preflight failed: not run, as in a whole cell
			}
		}
		var next []string
		closeness := map[string]float64{}
		stopped := true
		for _, c := range own {
			if records[c.Name] != nil {
				continue
			}
			if len(saved[c.Name]) == 0 {
				o.Log("%s | %s: no saved rival cell to pair with; this measure runs to n=%d", c.Name, row.Name(), o.N)
				fixed = true
				break
			}
			r := c.Rows[0]
			if dead, why := r.FailsOnPath(); dead {
				records[c.Name] = &fieldlab.Sequential{Bar: bar, Looks: d.Looks, Margin: d.Margin, N: keptRuns(r), Verdict: "behind (fails on the path: " + why + ")"}
				continue
			}
			stop, verdict, cmp, op := seq.Decide(bar, d, k, pairs(c, r, saved[c.Name], topups[c.Name], barRivals))
			o.Log("%s | %s: look %d (n=%d, one-sided α %.3g): %s %s", c.Name, row.Name(), k+1, keptRuns(r), d.AlphaAt(k), orOpen(verdict), comparisons(cmp))
			if stop {
				var alphas []float64
				for i := range d.Looks {
					alphas = append(alphas, d.AlphaAt(i))
				}
				records[c.Name] = &fieldlab.Sequential{Bar: bar, Looks: d.Looks, Alphas: alphas, Margin: d.Margin, N: keptRuns(r), Verdict: verdict, Against: cmp}
				continue
			}
			stopped = false
			for _, cm := range cmp {
				if v, ok := closeness[cm.Rival]; !ok || abs(cm.Rel) < v {
					closeness[cm.Rival] = abs(cm.Rel)
				}
			}
			for _, n := range op {
				if !slices.Contains(next, n) {
					next = append(next, n)
				}
			}
		}
		if fixed || stopped {
			break
		}
		// The closest open rivals first (the smallest |relative difference| in this look's comparisons).
		sort.SliceStable(next, func(i, j int) bool { return closeness[next[i]] < closeness[next[j]] })
		if a.TopUpMax > 0 && len(next) > a.TopUpMax {
			next = next[:a.TopUpMax]
		}
		open = next
	}
	if fixed {
		for minKept() < o.N && idx < 3*o.N {
			if err := step(); err != nil {
				return nil, err
			}
		}
		return own, nil
	}
	for i := range own {
		rec := records[own[i].Name]
		if rec == nil {
			continue
		}
		for _, r := range slices.Sorted(maps.Keys(topups[own[i].Name])) {
			rec.TopUps = append(rec.TopUps, fieldlab.TopUp{Rival: r, Runs: topups[own[i].Name][r]})
		}
		own[i].Rows[0].Sequential = rec
		own[i].Finish()
	}
	return own, nil
}

func abs(x float64) float64 { return math.Abs(x) }

func orOpen(v string) string {
	if v == "" {
		return "open"
	}
	return v
}

func comparisons(cs []seq.Comparison) string {
	var parts []string
	for _, c := range cs {
		parts = append(parts, fmt.Sprintf("%s %+.1f%% [%+.1f, %+.1f] n=%d %s", c.Rival, 100*c.Rel, 100*c.Lo, 100*c.Hi, c.Pairs, c.Outcome))
	}
	return "(" + strings.Join(parts, "; ") + ")"
}

// SequentialTable lists every own row's sequential record: the cell, the bar, the deciding look and its verdict, and
// each rival's paired relative difference with its interval at that look's level.
func SequentialTable(cards []*fieldlab.Scorecard) string {
	var b strings.Builder
	for _, sc := range cards {
		for _, c := range sc.Cells {
			for _, r := range c.Rows {
				q := r.Sequential
				if q == nil {
					continue
				}
				if b.Len() == 0 {
					b.WriteString("\n## Sequential decisions\n\nGroup-sequential design (core/internal/fieldlab/seq): one-sided levels per look, Bonferroni over looks, " +
						"so each kind of wrong decision has at most 2.5 % chance. Intervals are at the deciding look's level. Top-ups: rival runs " +
						"measured in the own row's job on the own row's seeds, past the saved ones.\n\n" +
						"| Cell | Row | Bar | Looks | n | Verdict | Against (relative, interval) | Top-ups |\n|---|---|---|---|---|---|---|---|\n")
				}
				var tops []string
				for _, t := range q.TopUps {
					tops = append(tops, fmt.Sprintf("%s +%d", t.Rival, len(t.Runs)))
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %v | %d | %s | %s | %s |\n", c.Name, r.Protocol, q.Bar, q.Looks, q.N, q.Verdict,
					strings.Trim(comparisons(q.Against), "()"), strings.Join(tops, ", "))
			}
		}
	}
	return b.String()
}
