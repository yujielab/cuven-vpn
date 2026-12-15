//go:build fieldlab && advlab

package copybar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// row makes a row of n runs, seeds 1..n, value base·(1+wobble) with a small seed-dependent wobble.
func row(name string, n int, base float64) fieldlab.Row {
	r := fieldlab.Row{Key: name, Protocol: name}
	for i := range n {
		w := float64(i%3-1) * 0.004 // −0.4 %, 0, +0.4 %: the same pattern for every row (paired seeds)
		r.Runs = append(r.Runs, fieldlab.Run{Index: i, Seed: uint64(i + 1), Value: base * (1 + w)})
	}
	r.Finish()
	return r
}

func cell(name string, higher bool, rows ...fieldlab.Row) fieldlab.Cell {
	return fieldlab.Cell{Name: name, Unit: "u", HigherIsBetter: higher, Rows: rows}
}

func TestVerdicts(t *testing.T) {
	o := Defaults()
	failing := row("hysteria2-bbr", 10, 30)
	for i := range failing.Runs {
		failing.Runs[i].Flag = "stall"
	}
	failing.Finish()
	cases := []struct {
		c     fieldlab.Cell
		want  string
		rival string
	}{
		// Throughput: Brutal is the better rival (22 > 20); the shipped Rome 25 is 13.6 % better; Rome-held is the base.
		{cell("down", true, row("Rome", 10, 25), row("Rome-held", 10, 22), row("hysteria2-bbr", 10, 20), row("hysteria2-brutal", 10, 22)), "lead", "hysteria2-brutal"},
		// 7 % better: not a clear lead.
		{cell("up", true, row("Rome", 10, 21.4), row("hysteria2-bbr", 10, 20), row("hysteria2-brutal", 10, 19)), "lead <10 %", "hysteria2-bbr"},
		// 2 % better: a tie.
		{cell("rpm", true, row("Rome", 10, 20.4), row("hysteria2-bbr", 10, 20), row("hysteria2-brutal", 10, 19)), "tie", "hysteria2-bbr"},
		// Lower is better: 1.08 against the better rival's 1.00 is 8 % behind.
		{cell("page", false, row("Rome", 10, 1.08), row("hysteria2-bbr", 10, 1.00), row("hysteria2-brutal", 10, 1.2)), "behind", "hysteria2-bbr"},
		// Lower is better, 1.0 against 1.28: a lead.
		{cell("page2", false, row("Rome", 10, 1.0), row("hysteria2-bbr", 10, 1.28), row("hysteria2-brutal", 10, 1.3)), "lead", "hysteria2-bbr"},
		// A rival that fails on the path is not the reference; the other one is.
		{cell("loss10", true, row("Rome", 10, 25), failing, row("hysteria2-brutal", 10, 24)), "tie", "hysteria2-brutal"},
		// Too few pairs.
		{cell("short", true, row("Rome", 3, 25), row("hysteria2-bbr", 3, 20)), "n/a", "hysteria2-bbr"},
		// No rival at all.
		{cell("none", true, row("Rome", 10, 25)), "n/a", ""},
	}
	var cards []*fieldlab.Scorecard
	for _, tc := range cases {
		cards = append(cards, &fieldlab.Scorecard{Cells: []fieldlab.Cell{tc.c}})
	}
	lines := Judge(cards, o)
	if len(lines) != len(cases) {
		t.Fatalf("%d lines for %d cells", len(lines), len(cases))
	}
	for i, l := range lines {
		if l.VsRival.Kind() != cases[i].want || l.VsRival.Other != cases[i].rival {
			t.Errorf("%s: %q against %q (rel %.3f [%.3f, %.3f]), want %q against %q", l.Cell, l.VsRival.Verdict, l.VsRival.Other,
				l.VsRival.Rel, l.VsRival.RelLo, l.VsRival.RelHi, cases[i].want, cases[i].rival)
		}
	}
	if v := lines[0].VsBase; v.Kind() != "lead" || v.Other != "Rome-held" {
		t.Errorf("against Rome-held: %+v", v)
	}
	tally := Count(lines)
	if tally != (Tally{Lead: 2, SmallLead: 1, Tie: 2, Behind: 1, NA: 2}) || tally.Met() {
		t.Errorf("tally %+v met %v", tally, tally.Met())
	}
	if !(Tally{Lead: 3, Tie: 2}).Met() || (Tally{Lead: 2, Tie: 2}).Met() || (Tally{Lead: 5, Behind: 1}).Met() {
		t.Error("Met: a clear lead in a majority of the cells run, none behind")
	}
	md := Markdown(lines, o)
	if !Resource("client CPU per GB, clean") || !Resource("connect, cold, launch to ready, clean") || Resource("page load p50, clean") {
		t.Error("Resource")
	}
	if !strings.Contains(md, "Copy bar NOT MET") || !strings.Contains(md, "| page |") || !strings.Contains(md, "## Resource cells") {
		t.Errorf("markdown:\n%s", md)
	}
}

// A failing Rome is behind; a failing only rival is a lead.
func TestFailures(t *testing.T) {
	o := Defaults()
	dead := func(r fieldlab.Row) fieldlab.Row {
		for i := range r.Runs {
			r.Runs[i].Flag = "stall"
		}
		r.Finish()
		return r
	}
	if v := Compare(cell("c", true), dead(row("Rome", 10, 5)), row("hysteria2-bbr", 10, 20), o); v.Kind() != "behind" {
		t.Errorf("failing Rome: %q", v.Verdict)
	}
	lines := Judge([]*fieldlab.Scorecard{{Cells: []fieldlab.Cell{cell("c", true, row("Rome", 10, 20), dead(row("hysteria2-bbr", 10, 1)))}}}, o)
	if lines[0].VsRival.Kind() != "lead" {
		t.Errorf("failing rival: %q", lines[0].VsRival.Verdict)
	}
}

// Load joins the rows of a cell split across two directories, refuses a row measured twice, and reads the stored
// Rome smoke run (n=1: every verdict n/a).
func TestLoad(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write := func(dir string, rows ...fieldlab.Row) {
		sc := fieldlab.Scorecard{Cells: []fieldlab.Cell{cell("down, clean", true, rows...)}}
		if err := sc.WriteJSON(filepath.Join(dir, "matrix-clean.json")); err != nil {
			t.Fatal(err)
		}
	}
	write(a, row("Rome", 10, 25), row("hysteria2-bbr", 10, 20))
	write(b, row("hysteria2-brutal", 10, 24))
	cards, err := Load(a, b)
	if err != nil {
		t.Fatal(err)
	}
	lines := Judge(cards, Defaults())
	if len(lines) != 1 || lines[0].VsRival.Other != "hysteria2-brutal" || lines[0].VsRival.Kind() != "tie" {
		t.Fatalf("joined: %+v", lines)
	}
	write(b, row("hysteria2-bbr", 10, 20))
	if _, err := Load(a, b); err == nil {
		t.Fatal("a row measured in two directories was accepted")
	}
	smoke := filepath.Join("..", "results", "rome-smoke")
	if _, err := os.Stat(smoke); err != nil {
		t.Skip("no stored smoke run")
	}
	cards, err = Load(smoke)
	if err != nil {
		t.Fatal(err)
	}
	o := Defaults()
	o.Rome = "Rome"
	lines = Judge(cards, o)
	if len(lines) == 0 {
		t.Fatal("no cells in the smoke run")
	}
	for _, l := range lines {
		if l.VsRival.Kind() != "n/a" {
			t.Errorf("%s: %q at n=1", l.Cell, l.VsRival.Verdict)
		}
	}
}

// Solomon's bar: every cell must lead; a tie fails except in a capped cell, which is "at limit + secondary metric";
// core/wg's paced cost cell pairs by run index (no seeds) and names its rows by alias.
func TestSolomonBar(t *testing.T) {
	o := Solomon()
	seedless := func(r fieldlab.Row) fieldlab.Row {
		for i := range r.Runs {
			r.Runs[i].Seed = 0
		}
		r.Finish()
		return r
	}
	cards := []*fieldlab.Scorecard{{Cells: []fieldlab.Cell{
		cell("bulk download, 10 % loss: 20 Mbit/s 80 ms", true, row("Solomon all", 10, 15), row("Solomon 标准", 10, 14), row("hysteria2-brutal", 10, 10), row("tuic-v5", 10, 9)),
		cell("connect, warm, clean: 20 Mbit/s 80 ms", false, row("Solomon all", 10, 81), row("hysteria2-bbr", 10, 80), row("wireguard", 10, 82)),
		cell("connect, cold, clean: 20 Mbit/s 80 ms", false, row("Solomon all", 10, 200), row("hysteria2-bbr", 10, 201)),
		cell("bulk upload, 3 % loss: 20 Mbit/s 80 ms", true, row("Solomon all", 10, 18.3), row("vless-reality-vision", 10, 18.0)),
		cell("client CPU per GB, paced 50 % upload, loopback in-process", false,
			seedless(row("Solomon HTTPS/3", 10, 4.1)), seedless(row("wireguard-go (bare)", 10, 4.0)), seedless(row("Solomon TCP carrier", 10, 5))),
	}}}
	lines := Judge(cards, o)
	want := []struct{ kind, capName, rival string }{
		{"wide lead", "", "hysteria2-brutal"}, // the better rival in a higher-is-better cell (10 against 9)
		{AtLimit, "warm connect", "hysteria2-bbr"},
		{"tie", "", "hysteria2-bbr"},
		{AtLimit, "3 % loss upload", "vless-reality-vision"},
		{AtLimit, "upload CPU against WireGuard", "wireguard"},
	}
	if len(lines) != len(want) {
		t.Fatalf("%d lines", len(lines))
	}
	for i, l := range lines {
		if l.VsRival.Kind() != want[i].kind || l.Cap != want[i].capName || l.VsRival.Other != want[i].rival {
			t.Errorf("%s: %q cap %q against %q, want %q cap %q against %q", l.Cell, l.VsRival.Verdict, l.Cap, l.VsRival.Other,
				want[i].kind, want[i].capName, want[i].rival)
		}
	}
	if lines[4].VsRival.Pairs != 10 {
		t.Errorf("seedless cost cell paired %d runs, want 10 by index", lines[4].VsRival.Pairs)
	}
	if v := lines[0].VsBase; v.Other != "Solomon 标准" || v.Kind() != "lead" { // 7 %: a lead under the strict bar
		t.Errorf("against Solomon: %+v", v)
	}
	tally := Count(lines)
	if tally.Capped != 3 || tally.Tie != 1 || tally.MetStrict() {
		t.Errorf("tally %+v strict met %v", tally, tally.MetStrict())
	}
	if !(Tally{Lead: 4, Capped: 2, NA: 1}).MetStrict() || (Tally{Lead: 4, SmallLead: 1}).MetStrict() {
		t.Error("MetStrict: leads and capped cells only")
	}
	md := Markdown(lines, o)
	for _, s := range []string{"## Capped cells", "every cell must lead", "| clean page load | page load on the lossy and high-RTT paths | (not measured) |"} {
		if !strings.Contains(md, s) {
			t.Errorf("markdown lacks %q:\n%s", s, md)
		}
	}
	// A capped cell where the rival is not the one the cap names stays an ordinary tie.
	o2 := Solomon()
	l := Judge([]*fieldlab.Scorecard{{Cells: []fieldlab.Cell{cell("client CPU per GB, paced 50 % upload, x", false,
		seedless(row("Solomon HTTPS/3", 10, 4.1)), seedless(row("hysteria2 (app/v2.14.0 processes, BBR)", 10, 4.0)))}}}, o2)
	if l[0].Cap != "" || l[0].VsRival.Kind() != "tie" {
		t.Errorf("CPU cell against hysteria2: cap %q, %q", l[0].Cap, l[0].VsRival.Verdict)
	}
}

// The owner's thresholds (12/9): a lead from 5 % (interval excluding 0) passes, from 10 % it is a wide lead; a tie
// fails. A tied cell at a computable limit for both rows (within 2 %) is capped for a person to confirm.
func TestSolomonThresholdsAndLimits(t *testing.T) {
	o := Solomon()
	cards := []*fieldlab.Scorecard{{Cells: []fieldlab.Cell{
		cell("connect, cold, 1 % loss: 20 Mbit/s 80 ms", false, row("Solomon all", 10, 186), row("tuic-v5", 10, 200)),         // 7 %: lead
		cell("bulk download, 1 % loss: 20 Mbit/s 80 ms", true, row("Solomon all", 10, 19.8), row("hysteria2-bbr", 10, 19.85)), // at the 20 Mbit/s limit
		cell("connect, cold, 300 ms RTT: 20 Mbit/s clean", false, row("Solomon all", 10, 302), row("tuic-v5", 10, 301)),       // at one RTT
		cell("bulk download, 3 % loss: 20 Mbit/s 80 ms", true, row("Solomon all", 10, 15.0), row("hysteria2-bbr", 10, 15.1)),  // tie, far from the limit
		cell("bulk upload (counted at the receiver), policed: 10 Mbit/s policer on 50 Mbit/s, 80 ms", true,
			row("Solomon all", 10, 9.9), row("wireguard", 10, 9.95)), // the policer's 10 Mbit/s
	}}}
	for i, u := range []string{"ms", "Mbit/s", "ms", "Mbit/s", "Mbit/s"} {
		cards[0].Cells[i].Unit = u
	}
	lines := Judge(cards, o)
	want := []string{"lead", AtLimit, AtLimit, "tie", AtLimit}
	for i, l := range lines {
		if l.VsRival.Kind() != want[i] {
			t.Errorf("%s: %q, want %q", l.Cell, l.VsRival.Verdict, want[i])
		}
		if want[i] == AtLimit && (l.Cap != ComputedCap || l.Secondary != "(to be named)") {
			t.Errorf("%s: cap %q secondary %q", l.Cell, l.Cap, l.Secondary)
		}
	}
	tally := Count(lines)
	if tally.Lead != 1 || tally.Wide != 0 || tally.Capped != 3 || tally.Tie != 1 || tally.MetStrict() {
		t.Errorf("tally %+v", tally)
	}
	if !(Tally{Lead: 3, Capped: 1}).MetStrict() {
		t.Error("leads under 10 % and capped cells meet the bar")
	}
	md := Markdown(lines[:3], o)
	if !strings.Contains(md, "MET, pending a person's confirmation of 2 capped cells") ||
		!strings.Contains(md, "| "+ComputedCap+" | secondary metric: (to be named) | bulk download, 1 % loss") {
		t.Errorf("markdown:\n%s", md)
	}
	if _, _, ok := Limit("page load p50, clean: 20 Mbit/s 80 ms", "s"); ok {
		t.Error("page load has no computed limit")
	}
	if l, _, ok := Limit("bulk download, policed: 10 Mbit/s policer on 50 Mbit/s, 80 ms", "Mbit/s"); !ok || l != 10 {
		t.Errorf("policed limit %v %v", l, ok)
	}
}
