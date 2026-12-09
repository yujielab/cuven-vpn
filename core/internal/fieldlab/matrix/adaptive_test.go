//go:build fieldlab && advlab && linux

package matrix

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/copybar"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/seq"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

type fakeRow string

func (f fakeRow) Name() string   { return string(f) }
func (f fakeRow) Config() string { return "" }
func (f fakeRow) Start(*speed.Bridge) (speed.Session, error) {
	return speed.Session{}, errors.New("fake")
}

// noise is a deterministic draw in [-1, 1) from a run's seed and the row (common random numbers across rows).
func noise(seed uint64, row string) float64 {
	h := seed*0x9e3779b97f4a7c15 ^ uint64(len(row))*0xbf58476d1ce4e5b9
	h ^= h >> 31
	return float64(h%2000)/1000 - 1
}

// fakeCells is a measure whose one cell is "name"; value gives a row's value at a run index.
func fakeCells(name string, higher bool, value func(row string, i int) float64, calls map[string][]int) func([]speed.Protocol) []fieldlab.Cell {
	return func(ps []speed.Protocol) []fieldlab.Cell {
		i, p := speed.Index(), ps[0].Name()
		calls[p] = append(calls[p], i)
		r := fieldlab.Row{Key: p, Protocol: p, Runs: []fieldlab.Run{{Index: i, Seed: speed.RunSeed(i), Value: value(p, i)}}}
		return []fieldlab.Cell{{Name: name, HigherIsBetter: higher, Rows: []fieldlab.Row{r}}}
	}
}

func savedDir(t *testing.T, key, cell string, higher bool, value func(row string, i int) float64, rivals ...string) string {
	dir := t.TempDir()
	c := fieldlab.Cell{Name: cell, HigherIsBetter: higher}
	for _, r := range rivals {
		row := fieldlab.Row{Key: r, Protocol: r}
		for i := range 10 {
			row.Runs = append(row.Runs, fieldlab.Run{Index: i, Seed: speed.RunSeed(i), Value: value(r, i)})
		}
		c.Rows = append(c.Rows, row)
	}
	sc := fieldlab.Scorecard{Cells: []fieldlab.Cell{c}}
	if err := sc.WriteJSON(filepath.Join(dir, "matrix-"+key+".json")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAdaptiveStopsEarlyOnAClearLead(t *testing.T) {
	speed.RetryInPlace(3)
	defer speed.RetryInPlace(0)
	val := func(row string, i int) float64 {
		base := 100.0
		if row == "Solomon all" {
			base = 130
		}
		return base * (1 + 0.02*noise(speed.RunSeed(i), row))
	}
	cell := "bulk upload, loss10"
	a := &Adaptive{Pair: []string{savedDir(t, "loss10", cell, true, val, "tuic-v5", "hysteria2-bbr", "wireguard")}, TopUpMax: 2}
	mp := speed.MatrixPaths()[3]
	d, ok := a.design("up", mp.Key, "Solomon all")
	if !ok {
		t.Fatal("up is not adaptive for Solomon all")
	}
	calls := map[string][]int{}
	o := Options{N: 10, Log: t.Logf}
	cs, err := a.run(o, mp, "up", fakeRow("Solomon all"), d, fakeCells(cell, true, val, calls))
	if err != nil {
		t.Fatal(err)
	}
	q := cs[0].Rows[0].Sequential
	if q == nil || q.Verdict != "lead" || q.N != 4 || len(cs[0].Rows[0].Runs) != 4 || len(q.TopUps) != 0 || len(q.Against) != 3 {
		t.Fatalf("record %+v, %d runs", q, len(cs[0].Rows[0].Runs))
	}
	if len(calls) != 1 {
		t.Errorf("rivals ran in a smooth cell: %v", calls)
	}
	// The copy bar reports the design's verdict.
	best := a.saved["loss10"][cell]["tuic-v5"]
	best.Finish()
	v := copybar.Compare(cs[0], cs[0].Rows[0], best, copybar.Options{Lead: 0.10, Tie: 0.05, MinPairs: 10, Strict: true})
	if v.Kind() != "wide lead" || v.Pairs != 4 || !strings.Contains(v.Verdict, "sequential") {
		t.Errorf("copy bar: %+v", v)
	}
}

// An extended cell runs past the saved n: the open rivals (at most TopUpMax, the closest first) are measured at the
// own row's indices, on the same seeds, and kept in the record; a missing saved cell falls back to n.
func TestAdaptiveTopUps(t *testing.T) {
	speed.RetryInPlace(3)
	defer speed.RetryInPlace(0)
	// Lower is better. Solomon is 6 % faster than tuic-v5 (close: needs more runs), far ahead of wireguard, and 4 %
	// ahead of hysteria2-bbr.
	means := map[string]float64{"Solomon all": 94, "tuic-v5": 100, "wireguard": 200, "hysteria2-bbr": 98}
	val := func(row string, i int) float64 {
		return means[row] * (1 + 0.08*noise(speed.RunSeed(i), row))
	}
	cell := "connect, warm, loss10"
	a := &Adaptive{Pair: []string{savedDir(t, "loss10", cell, false, val, "tuic-v5", "wireguard", "hysteria2-bbr")},
		Extend: DefaultExtend, ExtendRows: []string{"Solomon all"}, TopUpMax: 2}
	calls := map[string][]int{}
	a.newRival = func(name string) (speed.Protocol, error) { return fakeRow(name), nil }
	mp := speed.MatrixPaths()[3]
	d, ok := a.design("connect", mp.Key, "Solomon all")
	if !ok || d.Cap() != 60 {
		t.Fatalf("connect@loss10: %v %v", d, ok)
	}
	cs, err := a.run(Options{N: 10, Log: t.Logf}, mp, "connect", fakeRow("Solomon all"), d, fakeCells(cell, false, val, calls))
	if err != nil {
		t.Fatal(err)
	}
	q := cs[0].Rows[0].Sequential
	if q == nil || q.N <= 10 {
		t.Fatalf("record %+v", q)
	}
	for i, idx := range calls["Solomon all"] {
		if idx != i {
			t.Fatalf("own indices %v", calls["Solomon all"])
		}
	}
	if len(calls["wireguard"]) != 0 {
		t.Errorf("wireguard, decided at the first look, was topped up: %v", calls["wireguard"])
	}
	for _, tu := range q.TopUps {
		for _, r := range tu.Runs {
			if r.Index < 10 || r.Seed != speed.RunSeed(r.Index) {
				t.Errorf("%s top-up run %+v", tu.Rival, r)
			}
		}
	}
	if len(q.TopUps) == 0 || len(q.TopUps) > 2 {
		t.Errorf("top-ups %+v", q.TopUps)
	}
	t.Logf("verdict %s at n=%d, %s", q.Verdict, q.N, comparisons(q.Against))
	// No saved cell: the fixed n.
	b := &Adaptive{Pair: []string{t.TempDir()}, TopUpMax: 2}
	cs, err = b.run(Options{N: 10, Log: t.Logf}, mp, "up", fakeRow("Solomon all"), mustDesign(b, "up"), fakeCells("bulk upload, loss10", true, val, map[string][]int{}))
	if err != nil || cs[0].Rows[0].Sequential != nil || len(cs[0].Rows[0].Runs) != 10 {
		t.Errorf("fallback: %v, %+v", err, cs[0].Rows[0])
	}
}

func mustDesign(a *Adaptive, m string) seq.Design {
	d, _ := a.design(m, "loss10", "Solomon all")
	return d
}

// The adaptive own rows' directory merges with the rivals' fixed-n one, and the table lists the decisions.
func TestMergeAdaptive(t *testing.T) {
	rv := Options{N: 10, ClientCPUs: 2, Solomon: "none", Rivals: DefaultRivals}
	rv.defaults()
	own := rv
	own.Solomon, own.Rivals, own.Adaptive = "all=obf:1", []string{}, &Adaptive{Pair: []string{"x"}, TopUpMax: 2}
	write := func(o Options, rows ...fieldlab.Row) string {
		dir := t.TempDir()
		_ = writeSettings(Options{Out: dir, N: o.N, MaxRuns: o.MaxRuns, ClientCPUs: o.ClientCPUs, Sender: o.Sender, Measure: o.Measure, Solomon: o.Solomon, Rivals: o.Rivals, Adaptive: o.Adaptive})
		sc := fieldlab.Scorecard{Commit: "c", Cells: []fieldlab.Cell{{Name: "bulk upload, " + speed.MatrixPaths()[0].Path.Name, HigherIsBetter: true, Rows: rows}}}
		if err := sc.WriteJSON(filepath.Join(dir, "matrix-clean.json")); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	r := fieldlab.Row{Key: "tuic-v5", Protocol: "tuic-v5", Runs: []fieldlab.Run{{Seed: 1, Value: 1}}}
	s := fieldlab.Row{Key: "Solomon all", Protocol: "Solomon all", Runs: []fieldlab.Run{{Seed: 1, Value: 2}},
		Sequential: &fieldlab.Sequential{Bar: "solomon", Looks: []int{4, 6, 8, 10}, N: 4, Verdict: "lead"}}
	out := t.TempDir()
	if err := Merge([]string{write(rv, r), write(own, s)}, out, nil); err != nil {
		t.Fatal(err)
	}
	table, _ := os.ReadFile(filepath.Join(out, "MATRIX.md"))
	if !strings.Contains(string(table), "Adaptive n (") || !strings.Contains(string(table), "## Sequential decisions") {
		t.Errorf("table:\n%s", table)
	}
}
