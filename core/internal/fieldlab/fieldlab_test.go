//go:build fieldlab && advlab

package fieldlab

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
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
// marks a run the harness failed, a negative value a flagged run kept at its
// magnitude.
func row(ref bool, values ...float64) Row {
	r := Row{Key: fmt.Sprint(ref), Reference: ref}
	for i, v := range values {
		run := Run{Index: i, Seed: uint64(i + 1), Value: v}
		switch {
		case math.IsNaN(v):
			run.Value, run.Harness = 0, "test harness failure"
		case v < 0:
			run.Value, run.Flag = -v, "test flag"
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
	if k := Compare(up, ra, rb); k.Verdict != "lead" || k.All.Pairs != 12 || math.Abs(k.All.Diff.Mean-1.5) > 1e-9 {
		t.Fatalf("%+v", k)
	}
}

// TestFlaggedKept: a flagged run counts in the all-pairs analysis at its
// value; a lead needs the clean and the all analyses to agree.
func TestFlaggedKept(t *testing.T) {
	ref := row(true, 12, 12.1, 11.9, 12, 12.2, 11.8, 12, 12.1, 11.9, 12, 12, 12)
	other := row(false, 18, 18.1, 17.9, -1, 18.2, 17.8, 18, 18.1, 17.9, 18, 18, 18)
	k := Compare(up, ref, other)
	if other.Flagged() != 1 || other.Summary.N != 12 || other.CleanSummary.N != 11 {
		t.Fatalf("counts %d %d %d", other.Flagged(), other.Summary.N, other.CleanSummary.N)
	}
	if k.CleanOnly.Pairs != 11 || k.All.Pairs != 12 || k.Verdict != "loss" || math.Abs(k.FlaggedOther-1.0/12) > 1e-9 {
		t.Fatalf("%+v", k)
	}
	// A row stalling in a third of its runs: the clean pairs show a loss, all
	// pairs do not; the comparison is a tie, not a loss.
	stalls := row(false, 18, -0.5, 18, 18, -0.5, 18, 18, -0.5, 18, 18, -0.5, 18, 18, -0.5, 18)
	ref15 := row(true, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12)
	if k := Compare(up, ref15, stalls); k.CleanOnly.Verdict != "loss" || k.All.Verdict == "loss" || k.Verdict != "tie" {
		t.Fatalf("%+v", k)
	}
}

// fakeCell runs RunCell with per-row value functions.
func fakeCell(t *testing.T, n, maxRuns int, values ...func(i int) float64) Cell {
	t.Helper()
	c := Cell{HigherIsBetter: true}
	for k := range values {
		c.Rows = append(c.Rows, Row{Key: fmt.Sprint("row", k), Reference: k == 0})
	}
	RunCell(&c, n, maxRuns, func(i int) uint64 { return uint64(i + 1) }, func(k, i int, seed uint64) Run {
		v := values[k](i)
		switch {
		case math.IsNaN(v):
			return Run{Harness: "helper exited"}
		case v < 0:
			return Run{Value: -v, Flag: "stall"}
		}
		return Run{Value: v}
	})
	return c
}

// TestRunCellOneFailure is R3's probe end to end: Solomon 12.2 against
// WireGuard 18.2 with one WireGuard run failed in the harness must still give
// 10 pairs and a loss, not n/a.
func TestRunCellOneFailure(t *testing.T) {
	sol := func(i int) float64 { return 12.2 + 0.05*float64(i%3) }
	wgv := func(i int) float64 {
		if i == 3 {
			return math.NaN()
		}
		return 18.2 + 0.1*float64(i%4)
	}
	c := fakeCell(t, 10, 20, sol, wgv)
	if len(c.Comparisons) != 1 {
		t.Fatalf("comparisons %+v", c.Comparisons)
	}
	k := c.Comparisons[0]
	if k.All.Pairs != 10 || k.Verdict != "loss" || c.Rows[1].Failed() != 1 || c.Rows[0].Capped || c.Rows[1].Capped {
		t.Fatalf("%+v rows %+v", k, c.Rows)
	}
	if len(c.Rows[0].Runs) != 11 || len(c.Rows[1].Runs) != 11 {
		t.Fatalf("runs: ref %d, other %d (both should run index 10)", len(c.Rows[0].Runs), len(c.Rows[1].Runs))
	}
}

// TestRunCellFlaggedStall is R3's second probe: WireGuard run 3 a flagged
// 0.27 stall must not turn a clear loss into a tie; the loop runs on until
// 10 clean pairs.
func TestRunCellFlaggedStall(t *testing.T) {
	sol := func(i int) float64 { return 12.2 + 0.05*float64(i%3) }
	wgv := func(i int) float64 {
		if i == 3 {
			return -0.27
		}
		return 18.2 + 0.1*float64(i%4)
	}
	c := fakeCell(t, 10, 20, sol, wgv)
	k := c.Comparisons[0]
	if k.Verdict != "loss" || k.CleanOnly.Pairs != 10 || k.All.Pairs != 11 || c.Rows[1].Flagged() != 1 {
		t.Fatalf("%+v", k)
	}
}

// TestRunCellCleanCapped: a row flagged in most runs reaches 10 kept pairs
// but not 10 clean ones by the cap: unstable, never a tie.
func TestRunCellCleanCapped(t *testing.T) {
	sol := func(int) float64 { return 12 }
	stall := func(i int) float64 {
		if i%2 == 1 {
			return -0.3
		}
		return 18
	}
	c := fakeCell(t, 10, 12, sol, stall)
	if k := c.Comparisons[0]; !strings.HasPrefix(k.Verdict, "unstable (6 clean pairs") {
		t.Fatalf("%+v", k)
	}
}

// TestNoDataKept: a tunnel that carried nothing is a flagged run at 0, kept
// and compared, not a harness failure.
func TestNoDataKept(t *testing.T) {
	tr := Transfer{Failure: "no data: " + ErrNoData.Error()}
	f := Flag(tr, 20, true)
	if !strings.HasPrefix(f, "no data") {
		t.Fatal(f)
	}
	run := Run{Value: tr.Mbps, Flag: f}
	if !run.Kept() || run.Clean() {
		t.Fatal("a no-data run is kept and flagged")
	}
	if Flag(Transfer{Failure: "tunnel did not carry a connection: x"}, 20, false) == "" {
		t.Fatal("a failed dial is flagged")
	}
}

// TestRunCellCapped: a row that fails most runs stops at the cap and its
// comparison is unstable.
func TestRunCellCapped(t *testing.T) {
	sol := func(int) float64 { return 12 }
	bad := func(i int) float64 {
		if i%3 != 0 {
			return math.NaN()
		}
		return 18
	}
	c := fakeCell(t, 10, 20, sol, bad)
	k := c.Comparisons[0]
	if !c.Rows[1].Capped || !strings.HasPrefix(k.Verdict, "unstable") || k.All.Pairs != 7 {
		t.Fatalf("%+v", k)
	}
	md := (&Scorecard{Label: Label, Cells: []Cell{c}}).Markdown()
	if !strings.Contains(md, "capped") || !strings.Contains(md, "run 1 (seed 2): failed, not compared: helper exited") {
		t.Fatalf("markdown:\n%s", md)
	}
}

// TestRunCellNoReference: without a reference row each row reaches n kept runs.
func TestRunCellNoReference(t *testing.T) {
	c := Cell{Rows: []Row{{Key: "a"}, {Key: "b"}}}
	RunCell(&c, 5, 10, func(i int) uint64 { return uint64(i) }, func(k, i int, _ uint64) Run {
		if k == 1 && i == 0 {
			return Run{Harness: "x"}
		}
		return Run{Value: 1}
	})
	if c.Rows[0].Summary.N != 5 || c.Rows[1].Summary.N != 5 || len(c.Rows[1].Runs) != 6 {
		t.Fatalf("%+v", c.Rows)
	}
}

func TestFlag(t *testing.T) {
	ok := Transfer{Mbps: 15, LongestGap: 200 * time.Millisecond}
	if v := Flag(ok, 20, true); v != "" {
		t.Fatal(v)
	}
	if Flag(Transfer{Mbps: 1.5}, 20, true) == "" {
		t.Fatal("goodput below 10 % on a clean path")
	}
	if Flag(Transfer{Mbps: 1.5}, 20, false) != "" {
		t.Fatal("the share rule is for clean paths only")
	}
	if Flag(Transfer{Mbps: 15, LongestGap: MaxStall}, 20, false) == "" {
		t.Fatal("a gap of exactly MaxStall is a stall")
	}
	m := newMeter(3 * time.Second)
	t0 := time.Unix(1000, 0)
	m.start(t0)
	m.add(10, t0.Add(100*time.Millisecond))
	m.add(10, t0.Add(1300*time.Millisecond))
	m.add(10, t0.Add(1400*time.Millisecond))
	got := m.finish()
	// Goodput leaves out the first second (Settle): the 10 bytes read at
	// 100 ms are in the intervals but not in Bytes; stalls still span it all.
	if got.LongestGap != 1600*time.Millisecond || got.Bytes != 20 || got.Seconds != 2 || got.Intervals[1] != 10 || got.Intervals[13] != 10 {
		t.Fatalf("%+v", got)
	}
	if got := Summarize([]float64{1, 2, 3, 4}); got.Median != 2.5 || got.Q1 != 1.75 || got.Q3 != 3.25 {
		t.Fatalf("quantiles %+v", got)
	}
	if got := Summarize([]float64{10, 10, 10, 10, 10, 10, 10, 10, 2, 3}); got.Median != 10 || math.Abs(got.SlowShare()-0.2) > 1e-9 ||
		math.Abs(got.P10-2.9) > 1e-9 || got.P90 != 10 {
		t.Fatalf("slow share %v p10 %v p90 %v", got.SlowShare(), got.P10, got.P90)
	}
	// R2's mutants: distinct values pin p10/p90; a value exactly at 0.7 x
	// median is not slow; the rendered row shows (q1 - q3; p10 - p90).
	if got := Summarize([]float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}); math.Abs(got.P10-1.9) > 1e-9 || math.Abs(got.P90-9.1) > 1e-9 {
		t.Fatalf("p10 %v p90 %v", got.P10, got.P90)
	}
	if at := Summarize([]float64{7, 10, 10, 10, 10, 10, 10, 10, 10, 10}); at.Median != 10 || 7 != SlowFraction*at.Median || at.SlowShare() != 0 {
		t.Fatalf("a run at exactly 70 %% of the median counted slow: %v", at.SlowShare())
	}
	if bi := Summarize([]float64{9, 9, 9, 9, 9, 9, 17, 17, 14.99, 15}); bi.FastShare() != 0.3 {
		t.Fatalf("fast share %v (15 counts, 14.99 does not)", bi.FastShare())
	}
	ten := row(true, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
	md := (&Scorecard{Label: Label, Cells: []Cell{{Rows: []Row{ten}}}}).Markdown()
	if !strings.Contains(md, "5.50 (3.25 – 7.75; 1.90 – 9.10); 30 % < 70 % of median, 0 % ≥ 15 Mbit/s") {
		t.Fatalf("rendered row:\n%s", md)
	}
}

// TestUpload: the server measures an upload and returns its Transfer.
func TestUpload(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dir := t.TempDir()
	go ServeBulkTo(l, dir)
	for _, f := range []func(net.Conn, time.Duration, time.Duration) (Transfer, error){Upload, Download} {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		tr, err := f(c, 100*time.Millisecond, 500*time.Millisecond)
		c.Close()
		if err != nil || tr.Bytes == 0 || tr.Mbps <= 0 || len(tr.Intervals) != 5 || tr.LongestGap >= MaxStall {
			t.Fatalf("%+v %v", tr, err)
		}
	}
	// The upload's out-of-band copy is the server's own measurement.
	oob, ok := ReadUploadResult(dir)
	if !ok || oob.Bytes == 0 || len(oob.Intervals) != 5 {
		t.Fatalf("out-of-band result %+v %v", oob, ok)
	}
	if _, ok := ReadUploadResult(t.TempDir()); ok {
		t.Fatal("a result from an empty directory")
	}
}

func TestMarkdownLabels(t *testing.T) {
	m := ThisMachine()
	m.EndLoad()
	cell := Cell{Name: "c", Metric: "m", Unit: "u", HigherIsBetter: true, Path: "p", PathKind: "kind-x",
		Rows: []Row{row(true, 1, 2), {Protocol: "X", NotRun: "why"}}}
	cell.Finish()
	sc := Scorecard{Label: Label, Commit: "abc", Machine: m, Cells: []Cell{cell, cell}}
	md := sc.Markdown()
	for _, want := range []string{"`abc`", "CPUs", "GOMAXPROCS", "kernel", "load", "not run: why", "kind-x", "kept / flagged / failed", "Median (IQR; p10 – p90); slow, fast runs"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
	// The label and the provenance follow every table.
	if strings.Count(md, "「"+Label+"」 · commit `abc`") != 2 {
		t.Fatalf("label under every table:\n%s", md)
	}
	if strings.Contains(md, "not for publication") {
		t.Fatal("no diagnostics set")
	}
	sc.Diagnostics = []string{"CUVEN_FIELDLAB_CWND=1s"}
	if !strings.Contains(sc.Markdown(), "Diagnostic run, not for publication") {
		t.Fatal("diagnostic banner")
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

// TestUDPProxyMTU: datagrams whose IPv4 packet exceeds the path MTU are
// dropped and counted; the largest size is recorded.
func TestUDPProxyMTU(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	p, err := NewUDPProxy(echo.LocalAddr().(*net.UDPAddr).AddrPort(), Path{MTU: 1400}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(p.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 4096)
	for _, size := range []int{1400 - 28, 1400 - 27} {
		if _, err := c.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := c.Read(buf)
		if fits := size+28 <= 1400; fits != (err == nil && n == size) {
			t.Fatalf("size %d: fits %v, read %d %v", size, fits, n, err)
		}
	}
	up, down := p.MTUStats()
	if up.Oversize != 1 || up.MaxSize != 1401 || down.Oversize != 0 || down.MaxSize != 1400 {
		t.Fatalf("up %+v down %+v", up, down)
	}
	if _, err := NewUDPProxy(echo.LocalAddr().(*net.UDPAddr).AddrPort(), Path{MTU: 1400, ClientLink: true}, 1); err == nil {
		t.Fatal("the UDP proxy accepted a ClientLink path")
	}
	if (Path{}).mtu() != DefaultMTU {
		t.Fatal("default MTU")
	}
	// Fragmenting: the oversize datagram arrives whole, as two pieces of
	// 1368 and 61 bytes (one extra 20-byte header) on the link.
	pf, err := NewUDPProxy(echo.LocalAddr().(*net.UDPAddr).AddrPort(), Path{MTU: 1400, Fragment: true}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pf.Close()
	cf, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(pf.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer cf.Close()
	if _, err := cf.Write(make([]byte, 1409)); err != nil {
		t.Fatal(err)
	}
	_ = cf.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := cf.Read(buf); err != nil || n != 1409 {
		t.Fatalf("fragmented datagram: %d %v", n, err)
	}
	fu, fd := pf.MTUStats()
	ls, _ := pf.Stats()
	if fu.Fragmented != 1 || fu.Oversize != 0 || fd.Fragmented != 1 || ls.Sent != 2 || ls.BytesDelivered != 1409+20 {
		t.Fatalf("up %+v down %+v link %+v", fu, fd, ls)
	}
	var st MTUStats
	if got := (&UDPProxy{mtu: 1400, frag: true}).split(1409, &st); len(got) != 2 || got[0] != 1368 || got[1] != 61 {
		t.Fatalf("split %v", got)
	}
	if got := (&UDPProxy{mtu: 1400, frag: true}).split(3000, &st); got != nil {
		t.Fatalf("three fragments: %v", got)
	}
}

// TestFailsOnPath is R4's WireGuard-1420 case: on a 1400-byte black-hole
// path every WireGuard run stalls at 0. The row fails on the path, is kept
// out of the paired analysis, and the table shows Solomon's own goodput,
// never a relative difference against a zero base.
func TestFailsOnPath(t *testing.T) {
	c := Cell{HigherIsBetter: true}
	c.Rows = []Row{{Key: "solomon", Reference: true}, {Key: "wireguard", Protocol: "WireGuard", Mode: "MTU 1420"}}
	RunCell(&c, 10, 20, func(i int) uint64 { return uint64(i + 1) }, func(k, i int, _ uint64) Run {
		if k == 1 {
			return Run{Value: 0, Flag: "stall: no data for 10s inside the span"}
		}
		return Run{Value: 6.6 + 0.01*float64(i%3)}
	})
	k := c.Comparisons[0]
	if !strings.HasPrefix(k.Verdict, "other row fails on this path (20/20 runs flagged: stall") || k.All.Pairs != 0 {
		t.Fatalf("%+v", k)
	}
	md := (&Scorecard{Label: Label, Cells: []Cell{c}}).Markdown()
	for _, want := range []string{"「此路径上无法工作」", "working row alone: 6.61"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "+0.0 %") {
		t.Fatalf("relative against a zero base:\n%s", md)
	}
	// 70 % flagged is not dead; both dead is "both fail".
	r := row(false, -1, -1, -1, -1, -1, -1, -1, 5, 5, 5)
	if dead, _ := r.FailsOnPath(); dead {
		t.Fatal("70 % flagged is not dead")
	}
	all := row(true, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1)
	if Compare(up, all, row(false, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1)).Verdict != "both fail on this path" {
		t.Fatal("both fail")
	}
	if got := analysisCell(Analysis{Pairs: 10, Diff: Summary{Mean: 6.6}}); !strings.Contains(got, "zero base") {
		t.Fatal(got)
	}
}

// TestMain doubles as a crashing client helper for TestClientExitFlag.
func TestMain(m *testing.M) {
	if os.Getenv("FIELDLAB_TEST_CLIENT") == "panic-goroutine" {
		fmt.Fprintln(os.Stderr, TunnelMarker)
		go func() { panic("boom in a carrier goroutine") }()
		time.Sleep(5 * time.Second)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestClientExitFlag: a client that panics on a spawned goroutine after the
// tunnel marker is a flagged run, not a harness failure; a pre-setup error
// stays a harness failure.
func TestClientExitFlag(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "FIELDLAB_TEST_CLIENT=panic-goroutine")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("the helper should exit non-zero")
	}
	if f := ClientExitFlag([]byte(stderr.String())); f != "client crashed: panic: boom in a carrier goroutine" {
		t.Fatalf("%q from %q", f, stderr.String())
	}
	if f := ClientExitFlag([]byte("cuven-fieldlab: open setup.json: no such file\n")); f != "" {
		t.Fatalf("pre-setup error flagged: %q", f)
	}
	if f := ClientExitFlag([]byte(TunnelMarker + "\ncuven-fieldlab: killed\n")); f != "client exited after the tunnel started: cuven-fieldlab: killed" {
		t.Fatal(f)
	}
}

func FuzzClientExitFlag(f *testing.F) {
	f.Add([]byte(TunnelMarker + "\npanic: x\n"))
	f.Add([]byte("fatal error: y"))
	f.Fuzz(func(t *testing.T, b []byte) {
		flag := ClientExitFlag(b)
		if flag != "" && !strings.HasPrefix(flag, "client ") {
			t.Fatalf("%q", flag)
		}
	})
}

// TestInnerRTO: runs whose bulk sender's inner TCP had an RTO are kept,
// listed as "inner RTO (lab stand-in)", and counted in the row's share;
// rows without counters show no share.
func TestInnerRTO(t *testing.T) {
	r := row(true, 17, 8.5, 17, 17)
	for i := range r.Runs {
		st := &RunStats{ServerTCP: &TCPStats{}}
		if i == 1 {
			st.ServerTCP.Timeouts, st.SenderRTOs = 1, 1
		}
		r.Runs[i].Stats = st
	}
	r.Finish()
	if share, ok := r.InnerRTOShare(); !ok || share != 0.25 || r.Summary.N != 4 {
		t.Fatalf("share %v %v n %d", share, ok, r.Summary.N)
	}
	md := (&Scorecard{Label: Label, Cells: []Cell{{Rows: []Row{r}, HigherIsBetter: true}}}).Markdown()
	for _, want := range []string{"25 % inner RTO", "run 1 (seed 2): inner RTO (lab stand-in), kept at 8.50"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
	lossy := row(false, 17, 8.8, 17)
	for i := range lossy.Runs {
		lossy.Runs[i].Stats = &RunStats{ClientTCP: &TCPStats{}, SenderRetransmits: 15, SenderPathDrops: 15}
	}
	lossy.Runs[1].Stats.SenderPathDrops = 0
	md2 := (&Scorecard{Label: Label, Cells: []Cell{{Rows: []Row{lossy}, HigherIsBetter: true}}}).Markdown()
	for _, want := range []string{"33 % in-tunnel loss", "run 1 (seed 2): in-tunnel loss, kept at 8.80: the bulk sender retransmitted 15 inner segments, the path dropped 0"} {
		if !strings.Contains(md2, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md2)
		}
	}
	plain := row(true, 1, 2)
	if _, ok := plain.InnerRTOShare(); ok {
		t.Fatal("a share without counters")
	}
	dir := t.TempDir()
	WriteTCPStats(dir, ServerTCPFile, TCPStats{Timeouts: 3})
	if got := ReadTCPStats(dir, ServerTCPFile); got == nil || got.Timeouts != 3 || ReadTCPStats(dir, ClientTCPFile) != nil {
		t.Fatalf("%+v", got)
	}
}

// TestDelayQueueOrder: an item due later never holds back one due earlier
// that was pushed after it (the replay injector's case).
func TestDelayQueueOrder(t *testing.T) {
	q := newDelayQueue()
	defer q.close()
	got := make(chan int, 2)
	now := time.Now()
	q.push(now.Add(80*time.Millisecond), func() { got <- 2 })
	q.push(now.Add(10*time.Millisecond), func() { got <- 1 })
	if first := <-got; first != 1 {
		t.Fatalf("ran %d first", first)
	}
	if time.Since(now) > 60*time.Millisecond {
		t.Fatal("the earlier item waited behind the later one")
	}
	<-got
}
