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
		// Throughput: Brutal is the better rival (22 > 20); Rome-all 25 is 13.6 % better.
		{cell("down", true, row("Rome-all", 10, 25), row("Rome", 10, 22), row("hysteria2-bbr", 10, 20), row("hysteria2-brutal", 10, 22)), "lead", "hysteria2-brutal"},
		// 7 % better: not a clear lead.
		{cell("up", true, row("Rome-all", 10, 21.4), row("hysteria2-bbr", 10, 20), row("hysteria2-brutal", 10, 19)), "lead <10 %", "hysteria2-bbr"},
		// 2 % better: a tie.
		{cell("rpm", true, row("Rome-all", 10, 20.4), row("hysteria2-bbr", 10, 20), row("hysteria2-brutal", 10, 19)), "tie", "hysteria2-bbr"},
		// Lower is better: 1.08 against the better rival's 1.00 is 8 % behind.
		{cell("page", false, row("Rome-all", 10, 1.08), row("hysteria2-bbr", 10, 1.00), row("hysteria2-brutal", 10, 1.2)), "behind", "hysteria2-bbr"},
		// Lower is better, 1.0 against 1.28: a lead.
		{cell("page2", false, row("Rome-all", 10, 1.0), row("hysteria2-bbr", 10, 1.28), row("hysteria2-brutal", 10, 1.3)), "lead", "hysteria2-bbr"},
		// A rival that fails on the path is not the reference; the other one is.
		{cell("loss10", true, row("Rome-all", 10, 25), failing, row("hysteria2-brutal", 10, 24)), "tie", "hysteria2-brutal"},
		// Too few pairs.
		{cell("short", true, row("Rome-all", 3, 25), row("hysteria2-bbr", 3, 20)), "n/a", "hysteria2-bbr"},
		// No rival at all.
		{cell("none", true, row("Rome-all", 10, 25)), "n/a", ""},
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
	if v := lines[0].VsBase; v.Kind() != "lead" || v.Other != "Rome" {
		t.Errorf("against Rome: %+v", v)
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
	if v := Compare(cell("c", true), dead(row("Rome-all", 10, 5)), row("hysteria2-bbr", 10, 20), o); v.Kind() != "behind" {
		t.Errorf("failing Rome: %q", v.Verdict)
	}
	lines := Judge([]*fieldlab.Scorecard{{Cells: []fieldlab.Cell{cell("c", true, row("Rome-all", 10, 20), dead(row("hysteria2-bbr", 10, 1)))}}}, o)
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
	write(a, row("Rome-all", 10, 25), row("hysteria2-bbr", 10, 20))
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
