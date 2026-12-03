//go:build fieldlab && advlab

package fieldlab

import (
	"math"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
)

func TestSummarize(t *testing.T) {
	s := Summarize([]float64{10, 12, 14, 16, 18, 20, 22, 24, 26, 28})
	if s.N != 10 || s.Mean != 19 || math.Abs(s.SD-6.0553) > 1e-3 {
		t.Fatalf("%+v", s)
	}
	half := 2.262 * s.SD / math.Sqrt(10)
	if math.Abs(s.Lo-(19-half)) > 1e-9 || math.Abs(s.Hi-(19+half)) > 1e-9 {
		t.Fatalf("interval %v-%v", s.Lo, s.Hi)
	}
}

// row builds a row from paired values: values[i] is run i on seed i+1; NaN
// marks a failed run.
func row(ref bool, values ...float64) Row {
	r := Row{Reference: ref, Target: MinRuns}
	for i, v := range values {
		run := Run{Index: i, Seed: uint64(i + 1), Value: v}
		if math.IsNaN(v) {
			run.Value, run.Invalid = 0, "failed: test"
		}
		r.Runs = append(r.Runs, run)
	}
	r.Finish()
	return r
}

var up = Cell{HigherIsBetter: true}

func TestCompare(t *testing.T) {
	hi := row(true, 20, 20.1, 19.9, 20, 20.2, 19.8, 20, 20.1, 19.9, 20)
	lo := row(false, 10, 10.1, 9.9, 10, 10.2, 9.8, 10, 10.1, 9.9, 10)
	wide := row(false, 5, 25, 5, 25, 5, 25, 5, 25, 5, 25)
	if Compare(up, hi, lo).Verdict != "lead" || Compare(up, lo, hi).Verdict != "loss" || Compare(up, hi, wide).Verdict != "tie" {
		t.Fatal("verdicts")
	}
	if Compare(Cell{}, lo, hi).Verdict != "lead" {
		t.Fatal("lower is better")
	}
	if v := Compare(up, row(true, 30, 30, 30), lo).Verdict; !strings.HasPrefix(v, "n/a") {
		t.Fatalf("a lead with fewer than MinRuns pairs: %q", v)
	}
	if v := Compare(up, hi, Row{NotRun: "x"}).Verdict; !strings.HasPrefix(v, "n/a") {
		t.Fatalf("not-run row: %q", v)
	}
	// A difference inside the minimum effect is a tie even when its interval
	// excludes zero.
	if v := Compare(up, row(true, 10.2, 10.3, 10.1, 10.2, 10.4, 10.0, 10.2, 10.3, 10.1, 10.2), lo).Verdict; v != "tie" {
		t.Fatalf("2 %% effect: %q", v)
	}
}

// TestComparePaired: a lead that interval overlap would call a tie. Both rows
// swing with a shared per-seed load; the reference is 1.5 above on every seed.
func TestComparePaired(t *testing.T) {
	var a, b []float64
	for i := range 12 {
		load := float64(i%4) * 4 // 0..12, shared by both rows at this seed
		a = append(a, 20+load+1.5)
		b = append(b, 20+load)
	}
	ra, rb := row(true, a...), row(false, b...)
	if ra.Summary.Lo > rb.Summary.Hi {
		t.Fatal("test premise: the unpaired intervals should overlap")
	}
	if k := Compare(up, ra, rb); k.Verdict != "lead" || k.Pairs != 12 || math.Abs(k.Diff.Mean-1.5) > 1e-9 {
		t.Fatalf("%+v", k)
	}
}

// TestOutlierRow: one failed run in the other row is excluded from its
// summary and from the pairs, so it cannot erase a lead (R3's blocker).
func TestOutlierRow(t *testing.T) {
	sol := row(true, 12.2, 12.1, 12.3, 12.2, 12.2, 12.1, 12.3, 12.2, 12.2, 12.1, 12.2)
	wgv := row(false, 18.2, 18.5, 17.9, math.NaN(), 18.1, 18.4, 18.0, 18.3, 18.2, 18.6, 18.0)
	if wgv.Summary.N != 10 || wgv.Failed() != 1 || wgv.Unstable() {
		t.Fatalf("%+v failed %d", wgv.Summary, wgv.Failed())
	}
	if k := Compare(up, sol, wgv); k.Verdict != "loss" || k.Pairs != 10 {
		t.Fatalf("%+v", k)
	}
}

// TestUnstableRow: a row short of its target is unstable, and so n/a.
func TestUnstableRow(t *testing.T) {
	sol := row(true, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12)
	bad := row(false, 1, math.NaN(), 1, math.NaN(), 1, math.NaN(), 1, math.NaN(), 1, math.NaN())
	if !bad.Unstable() || Compare(up, sol, bad).Verdict != "n/a (unstable)" {
		t.Fatal("unstable")
	}
	md := (&Scorecard{Label: Label, Cells: []Cell{{Rows: []Row{sol, bad}, HigherIsBetter: true}}}).Markdown()
	if !strings.Contains(md, "unstable (5/10 failed)") || !strings.Contains(md, "run 1 (seed 2): failed: test") {
		t.Fatalf("markdown:\n%s", md)
	}
}

func TestValidity(t *testing.T) {
	ok := Transfer{Mbps: 15, Intervals: []int64{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}}
	if v := Validity(ok, 20, true); v != "" {
		t.Fatal(v)
	}
	if Validity(Transfer{Mbps: 1.5, Intervals: ok.Intervals}, 20, true) == "" {
		t.Fatal("goodput below 10 % on a clean path")
	}
	if Validity(Transfer{Mbps: 1.5, Intervals: ok.Intervals}, 20, false) != "" {
		t.Fatal("the share rule is for clean paths only")
	}
	stall := Transfer{Mbps: 15, Intervals: []int64{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
	if Validity(stall, 20, false) == "" {
		t.Fatal("1.1 s stall")
	}
	if got := Summarize([]float64{1, 2, 3, 4}); got.Median != 2.5 || got.Q1 != 1.75 || got.Q3 != 3.25 {
		t.Fatalf("quantiles %+v", got)
	}
}

func TestMarkdownLabels(t *testing.T) {
	m := ThisMachine()
	m.EndLoad()
	cell := Cell{Name: "c", Metric: "m", Unit: "u", HigherIsBetter: true, Path: "p", PathKind: "kind-x",
		Rows: []Row{row(true, 1, 2), {Protocol: "X", NotRun: "why"}}}
	sc := Scorecard{Label: Label, Commit: "abc", Machine: m, Cells: []Cell{cell, cell}}
	md := sc.Markdown()
	for _, want := range []string{"`abc`", "CPUs", "GOMAXPROCS", "kernel", "load", "not run: why", "kind-x", "valid / failed", "Median (IQR)"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
	// The label and the provenance follow every table.
	if strings.Count(md, "「"+Label+"」 · commit `abc`") != 2 {
		t.Fatalf("label under every table:\n%s", md)
	}
}

func TestArtifacts(t *testing.T) {
	all, err := Artifacts()
	if err != nil || len(all) == 0 {
		t.Fatalf("%v %v", all, err)
	}
	if a, ok := Lookup("hysteria"); !ok || a.Version == "" || len(a.SHA256) != 64 {
		t.Fatalf("hysteria pin %+v", a)
	}
	src, err := Sources()
	if err != nil || len(src) == 0 {
		t.Fatalf("sources %v %v", src, err)
	}
	for _, s := range src {
		if s.Name == "hysteria" && (s.Version != "v2.14.0" || !strings.Contains(s.Build, "c2b181e0b0e72b077e4b0b7297735af14d1f9929")) {
			t.Fatalf("hysteria source pin %+v", s)
		}
	}
	if _, err := Fetch(Artifact{Name: "x", Version: "1", Platform: "plan9/mips"}); err == nil || !strings.Contains(err.Error(), "pinned for") {
		t.Fatalf("platform check: %v", err)
	}
}

// TestUDPProxy: the proxy relays both ways and imposes its path's delay and
// loss.
func TestUDPProxy(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	path := Path{Up: emulate.Config{Delay: 20 * time.Millisecond}, Down: emulate.Config{Delay: 20 * time.Millisecond, Loss: 0.5}}
	p, err := NewUDPProxy(echo.LocalAddr().(*net.UDPAddr).AddrPort(), path, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(p.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := 0
	for i := range 40 {
		start := time.Now()
		_, _ = c.Write([]byte{byte(i)})
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 16)
		if _, err := c.Read(buf); err == nil {
			got++
			if rtt := time.Since(start); rtt < 40*time.Millisecond {
				t.Fatalf("round trip %v under the path's 40 ms", rtt)
			}
		}
	}
	if got < 8 || got > 32 {
		t.Fatalf("%d of 40 echoes with 50 %% loss one way", got)
	}
	up, down := p.Stats()
	if up.Sent != 40 || down.Loss == 0 {
		t.Fatalf("stats up %+v down %+v", up, down)
	}
	_ = netip.Addr{}
}
