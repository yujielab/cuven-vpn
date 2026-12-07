//go:build fieldlab && advlab && linux

package speed

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

func TestMain(m *testing.M) {
	RunRole()
	os.Exit(m.Run())
}

func requireLab(t *testing.T) {
	t.Helper()
	if os.Getenv("CUVEN_FIELDLAB") != "1" {
		t.Skip("set CUVEN_FIELDLAB=1 (root, iproute2) to run the field lab")
	}
	if err := checkTools(); err != nil {
		t.Skip(err)
	}
}

// TestBridgeDelivers checks the userspace netem itself, on the direct path with CUBIC: the connect at 80 ms RTT is
// one round trip for the handshake plus one for the request (≈ 160 ms); 20 and 100 Mbit/s lines deliver close to
// their rate both ways, at 20 and 200 ms; and no run is void (overflow, lag p99, stalls).
func TestBridgeDelivers(t *testing.T) {
	requireLab(t)
	for i, line := range []struct {
		rtt  time.Duration
		rate int64
	}{{80 * time.Millisecond, 20 * mbit}, {20 * time.Millisecond, 100 * mbit}, {200 * time.Millisecond, 100 * mbit}} {
		path := symmetric("calibration", line.rtt, line.rate, 0, nil)
		b, err := StartBridge(fmt.Sprintf("t%d", i), path, 1)
		if err != nil {
			t.Fatal(err)
		}
		stop, err := StartOrigin(b, "cubic")
		if err != nil {
			b.Close()
			t.Fatal(err)
		}
		s, _ := Direct{}.Start(b)
		c, err := Run(b, s, Job{Kind: "connect", Deadline: 10 * time.Second, Sender: "cubic"})
		if err != nil {
			t.Fatal(err)
		}
		if want := 2 * line.rtt.Seconds(); c.Seconds < want*0.97 || c.Seconds > want+0.05 {
			t.Errorf("connect at %v RTT took %.3f s, want ≈ %.3f", line.rtt, c.Seconds, want)
		}
		for _, kind := range []string{"down", "up"} {
			var r Result
			var h Health
			for attempt := range 2 { // a rare stall voids a run, and a void run is rerun, as in the cells
				before := b.Health()
				r, err = Run(b, s, Job{Kind: kind, Warm: max(3*time.Second, 20*line.rtt), Measure: 5 * time.Second, Deadline: time.Minute, Sender: "cubic"})
				if err != nil {
					t.Fatal(err)
				}
				if h = b.Health().Since(before); h.Void() == "" || attempt == 1 {
					break
				}
				t.Logf("void, rerun: %s", h.Void())
			}
			rate := float64(line.rate) / 1e6
			t.Logf("direct %.0f Mbit/s %v %s: %.1f Mbit/s; bridge lag p99 ≤ %v over %d packets, %d overflow",
				rate, line.rtt, kind, r.Mbit, h.LagQuantile(0.99), h.Packets(), h.Overflow)
			if r.Mbit < 0.75*rate || r.Mbit > 1.02*rate {
				t.Errorf("%s %.1f Mbit/s over a %.0f Mbit/s path", kind, r.Mbit, rate)
			}
			if why := h.Void(); why != "" {
				t.Error(why)
			}
		}
		stop()
		b.Close()
	}
}

// fieldRows are the rows built from this checkout. Competitor rows (tlab's) join through the same Protocol.
func fieldRows(t *testing.T) []Protocol {
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return []Protocol{Solomon{Carrier: "https3", Relay: relay}, Solomon{Carrier: "tcp", Relay: relay},
		BareWireGuard{}, BareWireGuard{MTU: 1280}, Direct{}}
}

// settings reads the run's settings from the environment: CUVEN_FIELDLAB_RUNS (n, default fieldlab.MinRuns),
// CUVEN_FIELDLAB_SENDERS (comma-separated of reno, cubic, bbr; default cubic,bbr) and CUVEN_FIELDLAB_SECONDS (the
// bulk window, default 30). MaxRuns is 3n: void and harness-failed runs are rerun up to it.
func settings() []Settings {
	n := fieldlab.MinRuns
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_RUNS")); err == nil && v > 0 {
		n = v
	}
	measure := 30 * time.Second
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_SECONDS")); err == nil && v > 0 {
		measure = time.Duration(v) * time.Second
	}
	senders := strings.Split(os.Getenv("CUVEN_FIELDLAB_SENDERS"), ",")
	if senders[0] == "" {
		senders = []string{"cubic", "bbr"}
	}
	var out []Settings
	for _, s := range senders {
		out = append(out, Settings{N: n, MaxRuns: 3 * n, Sender: strings.TrimSpace(s), Measure: measure})
	}
	return out
}

// keep filters paths by CUVEN_FIELDLAB_PATHS (comma-separated substrings of their names, or the key access-1400).
func keep(paths []Path) []Path {
	f := os.Getenv("CUVEN_FIELDLAB_PATHS")
	if f == "" {
		return paths
	}
	var out []Path
	for _, p := range paths {
		for _, part := range strings.Split(f, ",") {
			if strings.Contains(p.Name, part) || part == "access-1400" && p.ClientLink {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// diagnostics lists the settings that make a scorecard not for publication.
func diagnostics(set Settings) []string {
	var d []string
	if os.Getenv("CUVEN_FIELDLAB_RAW") == "1" {
		d = append(d, "RAW: before the bridge's merge and R5 review; not for publication")
	}
	for _, v := range []string{"CUVEN_FIELDLAB_PATHS", "CUVEN_FIELDLAB_SECONDS"} {
		if os.Getenv(v) != "" {
			d = append(d, v+"="+os.Getenv(v))
		}
	}
	if set.N < fieldlab.MinRuns {
		d = append(d, fmt.Sprintf("n=%d < %d", set.N, fieldlab.MinRuns))
	}
	return d
}

const method = "Speed cells (dns, core/internal/fieldlab/speed). Every run is a fresh bridge, origin and session; rows " +
	"pair by run index and seed (common random numbers). The bridge is two network namespaces joined by TUNs with " +
	"advlab/emulate applied to every packet in each direction, so TCP and UDP cross the same loss, delay, rate and " +
	"queue. The access-1400 cells (\"" + AccessName + "\") give the client a 1400 B link its kernel knows and drop server " +
	"packets above 1400 B without ICMP; they are not the blackhole-1400 or fragment-1400 models (fragment-1400: an in-path " +
	"fragmenter that ignores DF, no PMTUD signal). A run the bridge limited (overflow; delivery lag p99 > 500 µs over ≥ 1000 packets; any lag > 50 ms; " +
	"too many stalls of lag > 5 ms) is void and rerun, as is a run whose setup failed or whose requests did not reach " +
	"the origin from the row's own address. No client-side GSO/GRO, as on iOS: wireguard-go clients use " +
	"fieldlab.NoOffloadBind, the Solomon client runs with QUIC_GO_DISABLE_GSO=true (servers keep Linux defaults). The bridge runs on half the CPUs and every row's processes on the " +
	"others (PathKind gives the split); in a job under 10 s (connect, page load) no lag may exceed a quarter of the round " +
	"trip; a connect may have no stall, a longer job one plus one per 10 s). A cell whose void rates differ by row (Fisher's exact p < 0.05, or more than 20 points " +
	"from the reference), whose reference kept no run, or that runs at 100 Mbit/s on a host under 8 CPUs, is not " +
	"comparable on this host and not published. Before each cell every row runs once on a clean version of the path; " +
	"a row that does not connect there is not run, with its error, never penalised. A protocol failure (a timeout, a refused connection) is kept at the " +
	"deadline (times) or 0 (rates) and flagged; a row that does not connect across the path (a client not ready by " +
	"its deadline, a first request timing out through the tunnel) is such a failure, never a rerun. Mode says which " +
	"congestion controller crosses the lossy path, which is not always the sender set: Solomon's TCP carrier " +
	"downloads over the relay's BBR in every sender set. The container allows only reno and bbr as a namespace " +
	"default, so sender set cubic means cubic on the harness sockets and reno as the namespace default; on these " +
	"paths cubic and reno measured alike for direct kernel TCP (R5: 96.5/96.5 vs 95.5/96.5 Mbit/s clean at " +
	"100 Mbit/s, 200 ms; 1.44/1.35 vs 1.47/1.47 at 1 %, 80 ms; 0.65/0.84 vs 0.72/0.93 at 3 %, 80 ms)."

func scorecard(t *testing.T, set Settings) *fieldlab.Scorecard {
	commit, _ := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: strings.TrimSpace(string(commit)), When: time.Now(),
		Machine: fieldlab.ThisMachine(), Method: method, Diagnostics: diagnostics(set)}
	return sc
}

// writeScorecard writes sc's Markdown and JSON to CUVEN_FIELDLAB_OUT (a directory) as name.md and name.json.
func writeScorecard(t *testing.T, sc *fieldlab.Scorecard, name string) {
	sc.Machine.EndLoad()
	voidRates(sc)
	for _, c := range sc.Cells {
		if i := strings.Index(c.Note, NotComparable); i >= 0 {
			sc.Diagnostics = append(sc.Diagnostics, c.Name+": "+c.Note[i:])
		}
	}
	md := sc.Markdown()
	t.Log("\n" + md)
	dir := os.Getenv("CUVEN_FIELDLAB_OUT")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := sc.WriteJSON(filepath.Join(dir, name+".json")); err != nil {
		t.Fatal(err)
	}
}

func logCell(t *testing.T, c fieldlab.Cell) {
	for _, r := range c.Rows {
		t.Logf("%s | %s: mean %.3f [%.3f, %.3f] median %.3f n=%d, %d harness reruns (%d void), %d flagged%s", c.Name,
			r.Protocol, r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, r.Summary.Median, r.Summary.N, r.Failed(),
			Voids(r), r.Flagged(), map[bool]string{true: " (capped)"}[r.Capped])
	}
}

// voidRates adds each row's void rate over the scorecard's cells to its diagnostics, so a reviewer can see whether
// rerunning voids could favour one row (a row voided far more often than the others would be a bridge bias).
func voidRates(sc *fieldlab.Scorecard) {
	var keys []string
	void, all := map[string]int{}, map[string]int{}
	for _, c := range sc.Cells {
		for _, r := range c.Rows {
			if _, ok := all[r.Protocol]; !ok {
				keys = append(keys, r.Protocol)
			}
			void[r.Protocol] += Voids(r)
			all[r.Protocol] += len(r.Runs)
		}
	}
	for _, k := range keys {
		sc.Diagnostics = append(sc.Diagnostics, fmt.Sprintf("void runs, %s: %d of %d (%.1f %%)", k, void[k], all[k],
			100*float64(void[k])/float64(max(all[k], 1))))
	}
}

// TestSpeedTables runs the page-load and connect cells for each sender. CUVEN_FIELDLAB_CELLS picks "page",
// "connect" or both.
//
//	cd core && CUVEN_FIELDLAB=1 CUVEN_FIELDLAB_OUT=/tmp/speed go test -tags fieldlab,advlab ./internal/fieldlab/speed -run TestSpeedTables -timeout 0 -v
func TestSpeedTables(t *testing.T) {
	requireLab(t)
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	protocols := fieldRows(t)
	t.Logf("rows: %s", joinNames(protocols))
	for _, set := range settings() {
		sc := scorecard(t, set)
		if which == "" || which == "page" {
			for _, path := range keep(PagePaths()) {
				c := PageCell(path, protocols, set)
				logCell(t, c)
				sc.Cells = append(sc.Cells, c)
			}
		}
		if which == "" || which == "connect" {
			for _, path := range keep(ConnectPaths()) {
				for _, c := range ConnectCells(path, protocols, set) {
					logCell(t, c)
					sc.Cells = append(sc.Cells, c)
				}
			}
		}
		writeScorecard(t, sc, "speed-page-connect-"+set.Sender)
	}
}

// TestBulkTables runs the bulk goodput cells (both directions) and the RPM cells for each sender.
// CUVEN_FIELDLAB_CELLS picks "bulk" or "rpm"; CUVEN_FIELDLAB_PATHS keeps only matching paths.
func TestBulkTables(t *testing.T) {
	requireLab(t)
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	protocols := fieldRows(t)
	for _, set := range settings() {
		sc := scorecard(t, set)
		if which == "" || which == "bulk" {
			for _, up := range []bool{false, true} {
				for _, path := range keep(BulkPaths()) {
					c := BulkCell(path, protocols, up, set)
					logCell(t, c)
					sc.Cells = append(sc.Cells, c)
				}
			}
		}
		if which == "" || which == "rpm" {
			for _, path := range keep(RPMPaths()) {
				c := RPMCell(path, protocols, set)
				logCell(t, c)
				sc.Cells = append(sc.Cells, c)
			}
		}
		writeScorecard(t, sc, "speed-bulk-rpm-"+set.Sender)
	}
}

// TestFairQueueRPM is FQ-TUNNEL U's gate: working latency under a bulk upload (and, as a control, a download) for
// Solomon HTTPS/3 with the fair queue off (the reference) and on, against WireGuard at MTU 1280.
func TestFairQueueRPM(t *testing.T) {
	requireLab(t)
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bbr3 := os.Getenv("CUVEN_FIELDLAB_BBR3") == "1" // the client uploads with BBRv3 (lab install)
	protocols := []Protocol{Solomon{Carrier: "https3", Relay: relay, BBR3: bbr3},
		Solomon{Carrier: "https3", Relay: relay, FairQueue: true, BBR3: bbr3}, BareWireGuard{MTU: 1280}}
	for _, set := range settings() {
		sc := scorecard(t, set)
		for _, path := range keep(RPMPaths()) {
			for _, c := range []fieldlab.Cell{RPMUpCell(path, protocols, set), RPMCell(path, protocols, set)} {
				logCell(t, c)
				sc.Cells = append(sc.Cells, c)
			}
		}
		writeScorecard(t, sc, "speed-fq-rpm-"+set.Sender)
	}
}

// TestUplinkCC compares Solomon's upload controller, NewReno (the reference) against BBRv3 (lab install before its
// gate), with WireGuard-1280 beside them: RPM and goodput both ways on clean 80 ms (1 BDP), the 1 s FIFO and 1 %
// loss, and the upload's share against one direct NewReno flow on the 1 s FIFO. The download stays NewReno in both
// Solomon rows (the relay grants no bb3 before the gate): it is a control.
func TestUplinkCC(t *testing.T) {
	requireLab(t)
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	protocols := []Protocol{Solomon{Carrier: "https3", Relay: relay}, Solomon{Carrier: "https3", Relay: relay, BBR3: true},
		BareWireGuard{MTU: 1280}}
	var paths []Path
	for _, p := range BulkPaths() {
		switch p.Name {
		case "clean 20 Mbit/s 80 ms", "bloat 1 s FIFO", "1 % loss":
			if p.MTU == 0 {
				paths = append(paths, p)
			}
		}
	}
	for _, set := range settings() {
		sc := scorecard(t, set)
		for _, path := range keep(paths) {
			cells := []fieldlab.Cell{RPMUpCell(path, protocols, set), RPMCell(path, protocols, set),
				BulkCell(path, protocols, true, set), BulkCell(path, protocols, false, set)}
			if path.Name == "bloat 1 s FIFO" {
				cells = append(cells, ShareUpCell(path, protocols, set))
			}
			for _, c := range cells {
				logCell(t, c)
				sc.Cells = append(sc.Cells, c)
			}
		}
		writeScorecard(t, sc, "speed-uplink-cc-"+set.Sender)
	}
}

// TestBridgeHooks checks the Filter hook (a reset answers the client's SYN, so connect fails at once), Path.MTU
// (an oversize packet is dropped and counted) and the source check (a direct session's requests come from the
// client namespace, and a wrong Via is refused).
func TestBridgeHooks(t *testing.T) {
	requireLab(t)
	b, err := StartBridge("h0", symmetric("hooks", 20*time.Millisecond, 20*mbit, 0, nil), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	stop, err := StartOrigin(b, "cubic")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	s, _ := Direct{}.Start(b)
	if err := CheckVia(b, s); err != nil {
		t.Fatalf("direct session: %v", err)
	}
	wrong := s
	wrong.Via = InnerClient
	if err := CheckVia(b, wrong); err == nil {
		t.Fatal("a wrong Via was accepted")
	}
	b.SetFilter(func(pkt []byte, up bool, now time.Time) (bool, bool) {
		return up && len(pkt) > 33 && pkt[9] == 6 && int(pkt[22])<<8|int(pkt[23]) == OriginBase, true
	})
	start := time.Now()
	_, err = Run(b, s, Job{Kind: "connect", Deadline: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("connect through a resetting filter: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the reset took %v", d)
	}
	if h := b.Health(); h.Filtered == 0 {
		t.Fatal("no packet counted as filtered")
	}
	b.SetFilter(nil)
	if _, err := Run(b, s, Job{Kind: "connect", Deadline: 5 * time.Second}); err != nil {
		t.Fatalf("connect after removing the filter: %v", err)
	}
	// access-1400: the client's kernel clamps TCP to it, so direct TCP downloads with nothing dropped; wireguard-go at
	// MTU 1420 uploads (its 1480-byte datagrams are fragmented by the client's kernel), but its downstream 1480-byte
	// datagrams are dropped and counted (a black hole).
	path := access1400(Path{Name: "mtu", Up: emulate.Config{Delay: 10 * time.Millisecond}, Down: emulate.Config{Delay: 10 * time.Millisecond}})
	b2, err := StartBridge("h1", path, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	stop2, err := StartOrigin(b2, "cubic")
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	s2, _ := Direct{}.Start(b2)
	if r, err := Run(b2, s2, Job{Kind: "down", Warm: time.Second, Measure: time.Second, Deadline: 10 * time.Second}); err != nil || r.Mbit == 0 {
		t.Fatalf("direct TCP across access-1400: %v, %v", r, err)
	}
	if h := b2.Health(); h.Oversize != 0 || h.MaxDown > 1400 {
		t.Fatalf("direct TCP: oversize %d, max down %d", h.Oversize, h.MaxDown)
	}
	w, err := BareWireGuard{}.Start(b2)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	before := b2.Health()
	r, err := Run(b2, w, Job{Kind: "up", Warm: time.Second, Measure: 2 * time.Second, Deadline: 15 * time.Second})
	// With the lab's client bind (no UDP GSO, as on iOS) the client's kernel fragments the 1480 B datagrams
	// locally and they reach the bridge; with StdNetBind's GSO they were refused (EMSGSIZE) and the upload crawled
	// at 0.46 Mbit/s.
	if h := b2.Health().Since(before); err != nil || r.Mbit < 10 || h.Oversize != 0 || h.UpFragments == 0 || h.MaxUp > 1400 {
		t.Fatalf("wireguard-go at 1420, upload across access-1400: %.2f Mbit/s, %v, oversize %d, fragments up %d, max up %d",
			r.Mbit, err, h.Oversize, h.UpFragments, h.MaxUp)
	} else {
		t.Logf("wireguard-go at 1420, upload across access-1400: %.2f Mbit/s, %d fragments from the client's kernel, nothing dropped", r.Mbit, h.UpFragments)
	}
	before = b2.Health()
	_, _ = Run(b2, w, Job{Kind: "down", Warm: time.Second, Measure: time.Second, Deadline: 10 * time.Second})
	if h := b2.Health().Since(before); h.Oversize == 0 {
		t.Fatalf("wireguard-go at 1420, download across access-1400: nothing dropped (max down %d)", h.MaxDown)
	}
}

// TestVoidRules checks every void rule on synthetic lags, without a lab (R5: the 50 ms rule could never fire when it
// read the histogram, which stops at 10 ms).
func TestVoidRules(t *testing.T) {
	fill := func(n int, d time.Duration, b *Bridge) {
		for range n {
			b.health.lag(true, d)
		}
	}
	long := 20 * time.Second // a bulk run's span; 0 is a short run (connect, page load)
	rtt20 := LagLimit(Path{Up: emulate.Config{Delay: 10 * time.Millisecond}, Down: emulate.Config{Delay: 10 * time.Millisecond}})
	for _, c := range []struct {
		name  string
		span  time.Duration
		limit time.Duration // the path's lag limit; 0: MaxLag
		set   func(b *Bridge)
		void  bool
	}{
		{"clean", long, 0, func(b *Bridge) { fill(100_000, 50*time.Microsecond, b) }, false},
		{"one lag of 60 ms", long, 0, func(b *Bridge) { fill(100_000, 0, b); fill(1, 60*time.Millisecond, b) }, true},
		{"one stall of 80 packets at 40 ms, long run", long, 0, func(b *Bridge) { fill(100_000, 0, b); fill(80, 40*time.Millisecond, b) }, false},
		{"one stall of 80 packets at 40 ms, 20 ms path, long run", long, rtt20,
			func(b *Bridge) { fill(100_000, 0, b); fill(80, 40*time.Millisecond, b) }, false},
		{"one packet 6 ms late, 20 ms path, 5 s page load", 5 * time.Second, rtt20,
			func(b *Bridge) { fill(10_000, 0, b); fill(1, 6*time.Millisecond, b) }, true},
		{"one packet 6 ms late, 20 ms path, 20 s bulk", long, rtt20,
			func(b *Bridge) { fill(100_000, 0, b); fill(1, 6*time.Millisecond, b) }, false},
		{"one stall in 9.2 s (no cliff below StallEvery)", 9200 * time.Millisecond, 0,
			func(b *Bridge) { fill(100_000, 0, b); fill(80, 6*time.Millisecond, b) }, false},
		{"one stall of 6 ms, short run", 0, 0, func(b *Bridge) { fill(1000, 0, b); fill(10, 6*time.Millisecond, b) }, true},
		{"three separate stalls in a long run", long, 0, func(b *Bridge) {
			for range 3 {
				fill(10_000, 0, b)
				fill(80, 6*time.Millisecond, b)
			}
		}, false},
		{"four separate stalls in a long run", long, 0, func(b *Bridge) {
			for range 4 {
				fill(10_000, 0, b)
				fill(80, 6*time.Millisecond, b)
			}
		}, true},
		{"p99 of 600 µs", long, 0, func(b *Bridge) { fill(97_000, 0, b); fill(3_000, 600*time.Microsecond, b) }, true},
		{"p99 of 400 µs", long, 0, func(b *Bridge) { fill(97_000, 0, b); fill(3_000, 400*time.Microsecond, b) }, false},
		{"a short run's single 2 ms lag", 0, 0, func(b *Bridge) { fill(10, 0, b); fill(1, 2*time.Millisecond, b) }, false},
		{"overflow", long, 0, func(b *Bridge) { fill(10, 0, b); b.health.overflow.Add(1) }, true},
	} {
		b := &Bridge{}
		b.health.limit = c.limit
		before := b.Health()
		before.At = before.At.Add(-c.span)
		c.set(b)
		h := b.Health().Since(before)
		if got := h.Void() != ""; got != c.void {
			t.Errorf("%s: void %v (%q), want %v", c.name, got, h.Void(), c.void)
		}
	}
	// A connect may have no stall, whatever its span.
	b0 := &Bridge{}
	before := b0.Health()
	before.At = before.At.Add(-2 * time.Second)
	fill(1000, 0, b0)
	fill(5, 6*time.Millisecond, b0)
	if h := b0.Health().Since(before); h.VoidFor("connect") == "" || h.VoidFor("page") != "" {
		t.Errorf("connect with one stall in 2 s: %q; page: %q", h.VoidFor("connect"), h.VoidFor("page"))
	}
	if l := LagLimit(Path{Up: emulate.Config{Delay: 100 * time.Millisecond}, Down: emulate.Config{Delay: 100 * time.Millisecond}}); l != MaxLag {
		t.Errorf("lag limit at 200 ms: %v, want %v", l, MaxLag)
	}
	b := &Bridge{}
	fill(1, 60*time.Millisecond, b)
	if h := b.Health(); h.LargestLag != 60*time.Millisecond {
		t.Errorf("largest lag %v, want 60 ms", h.LargestLag)
	}
}

// TestConnectFailureIsProtocol: over a path that blocks UDP, Solomon HTTPS/3 (its client never becomes ready) and
// WireGuard (its first request times out through the tunnel) fail as the protocol, kept and flagged, not as the
// harness (R5: such failures were rerun and never compared).
func TestConnectFailureIsProtocol(t *testing.T) {
	requireLab(t)
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blocked := symmetric("UDP blocked", 20*time.Millisecond, 20*mbit, 0, nil)
	blocked.Up.Block, blocked.Up.BlockOn = emulate.MatchUDP, true
	set := Settings{N: 1, MaxRuns: 1, Sender: "cubic", Measure: time.Second}
	for _, p := range []Protocol{Solomon{Carrier: "https3", Relay: relay}, BareWireGuard{}} {
		err := withSession(blocked, p, set, 1, func(*Bridge, Session) error { return nil })
		run := result(0, err, 1)
		if run.Harness != "" || run.Flag == "" {
			t.Errorf("%s over a UDP-blocked path: harness %q, flag %q (err %v); want a flagged protocol failure", p.Name(), run.Harness, run.Flag, err)
		}
	}
}

// TestFisherExact checks the void-rate test against exact hypergeometric sums (computed apart, in Python).
func TestFisherExact(t *testing.T) {
	for _, c := range []struct {
		a, b, c, d int
		p          float64
	}{
		{16, 0, 6, 10, 0.000248}, // R5: Solomon HTTPS/3 16/16 void vs direct 6/16, 100 Mbit/s 20 ms
		{1, 9, 11, 3, 0.002759},
		{3, 7, 3, 7, 1},       // equal rates
		{0, 10, 2, 8, 0.4737}, // too few to tell
	} {
		if p := FisherExact(c.a, c.b, c.c, c.d); math.Abs(p-c.p) > 1e-3*c.p+1e-6 {
			t.Errorf("FisherExact(%d, %d, %d, %d) = %.6g, want %.6g", c.a, c.b, c.c, c.d, p, c.p)
		}
	}
}

// TestFragment: a 1480-byte IPv4 packet on a 1400 B path becomes two fragments with the right offsets, lengths and
// checksums, and their payloads join back to the original; a packet needing three is refused.
func TestFragment(t *testing.T) {
	pkt := make([]byte, 1480)
	pkt[0], pkt[9] = 0x45, 17
	binary.BigEndian.PutUint16(pkt[2:4], 1480)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
	for i := 20; i < len(pkt); i++ {
		pkt[i] = byte(i)
	}
	fs := fragment(pkt, 1400, make([]byte, 1<<16+128), 7)
	if len(fs) != 2 || len(fs[0]) != 1396 || len(fs[1]) != 20+1460-1376 {
		t.Fatalf("fragments %d, sizes %v", len(fs), []int{len(fs[0]), len(fs[1])})
	}
	if binary.BigEndian.Uint16(fs[0][6:8]) != 0x2000 || binary.BigEndian.Uint16(fs[1][6:8]) != 1376/8 {
		t.Fatalf("flags %#x %#x", binary.BigEndian.Uint16(fs[0][6:8]), binary.BigEndian.Uint16(fs[1][6:8]))
	}
	for _, f := range fs {
		if ipChecksum(f[:20]) != 0 || int(binary.BigEndian.Uint16(f[2:4])) != len(f) || binary.BigEndian.Uint16(f[4:6]) != 7 {
			t.Fatal("bad header")
		}
	}
	if !bytes.Equal(append(slices.Clone(fs[0][20:]), fs[1][20:]...), pkt[20:]) {
		t.Fatal("payloads do not join back")
	}
	if fragment(make([]byte, 3000), 1400, make([]byte, 1<<16+128), 0) != nil {
		t.Fatal("a packet needing three fragments was split")
	}
}

// TestMTUModels: wireguard-go at 1420 downloads across fragment-1400 (its 1480-byte datagrams split, counted) and
// not across blackhole-1400 (dropped, counted); ClientLink with Fragment is refused.
func TestMTUModels(t *testing.T) {
	requireLab(t)
	if _, err := StartBridge("m0", Path{MTU: 1400, ClientLink: true, Fragment: true}, 1); err == nil {
		t.Fatal("ClientLink with Fragment accepted")
	}
	for _, c := range []struct {
		name     string
		fragment bool
	}{{"blackhole-1400", false}, {"fragment-1400", true}} {
		path := Path{Name: c.name, MTU: 1400, Fragment: c.fragment, Up: emulate.Config{Delay: 10 * time.Millisecond}, Down: emulate.Config{Delay: 10 * time.Millisecond}}
		b, err := StartBridge("m1", path, 1)
		if err != nil {
			t.Fatal(err)
		}
		stop, err := StartOrigin(b, "cubic")
		if err != nil {
			b.Close()
			t.Fatal(err)
		}
		w, err := BareWireGuard{}.Start(b)
		if err != nil {
			stop()
			b.Close()
			t.Fatal(err)
		}
		r, err := Run(b, w, Job{Kind: "down", Warm: time.Second, Measure: 2 * time.Second, Deadline: 15 * time.Second})
		h := b.Health()
		w.Stop()
		stop()
		b.Close()
		t.Logf("%s: %.2f Mbit/s (%v), oversize %d, fragmented %d", c.name, r.Mbit, err, h.Oversize, h.Fragmented)
		if c.fragment && (err != nil || r.Mbit == 0 || h.Fragmented == 0 || h.Oversize != 0) {
			t.Fatalf("%s: wireguard-go did not cross as fragments", c.name)
		}
		if !c.fragment && (h.Oversize == 0 || h.Fragmented != 0) {
			t.Fatalf("%s: nothing dropped", c.name)
		}
	}
}

// MTUPaths are the three agreed 1400 B models on a 20 Mbit/s, 80 ms line: access-1400 (this bridge's), and
// blackhole-1400 and fragment-1400 with shape's names, as a cross-check of shape's runner.
func MTUPaths() []Path {
	line := func(name string) Path { return symmetric(name, 80*time.Millisecond, 20*mbit, 0, nil) }
	black := line("1400 B path, PMTU black hole both ways (no ICMP): clean 20 Mbit/s 80 ms")
	black.MTU = 1400
	frag := line("1400 B path, fragmenting: clean 20 Mbit/s 80 ms")
	frag.MTU, frag.Fragment = 1400, true
	return []Path{access1400(line("clean 20 Mbit/s 80 ms")), black, frag}
}

// quantile is the q-quantile of sorted xs, linearly interpolated.
func quantile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	pos := q * float64(len(xs)-1)
	i := int(pos)
	if i+1 >= len(xs) {
		return xs[len(xs)-1]
	}
	return xs[i] + (pos-float64(i))*(xs[i+1]-xs[i])
}

// TestMTUBaseline measures Solomon HTTPS/3 (平衡) on MTUPaths in both directions, for hs's option C before/after:
// per cell n runs (CUVEN_FIELDLAB_RUNS, default 5) of goodput (the bulk cell's method), the slow share (runs under
// half the line rate), a dead flag (no run above 0.5 Mbit/s), and IP bytes on the wire per payload byte, from a
// second transfer in the same session with no warm-up (the bridge's delivered bytes in each direction over it,
// divided by the bytes the receiver counted). Void and harness-failed runs are rerun, up to 3n.
//
//	cd core && CUVEN_FIELDLAB=1 CUVEN_FIELDLAB_MTU=1 go test -tags fieldlab,advlab ./internal/fieldlab/speed -run TestMTUBaseline -timeout 0 -v
func TestMTUBaseline(t *testing.T) {
	requireLab(t)
	if os.Getenv("CUVEN_FIELDLAB_MTU") != "1" {
		t.Skip("set CUVEN_FIELDLAB_MTU=1")
	}
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// CUVEN_FIELDLAB_RELAY_ARGS: extra relay flags, space-separated (e.g. -split-envelopes), named in the header.
	p := Solomon{Carrier: "https3", Relay: relay, RelayArgs: strings.Fields(os.Getenv("CUVEN_FIELDLAB_RELAY_ARGS"))}
	set := settings()[0]
	n := 5
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_RUNS")); err == nil && v > 0 {
		n = v
	}
	commit, _ := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	var md strings.Builder
	fmt.Fprintf(&md, "# Solomon HTTPS/3 (平衡) on the 1400 B models, %s\n\nRAW. Commit %s; extra relay flags: %q; sender set %s; %s. "+
		"n kept runs per cell; goodput over %v after max(5 s, 20 RTT); slow: under 10 Mbit/s (half the line); dead: no "+
		"run above 0.5 Mbit/s; wire/payload: IP bytes the bridge delivered in the data direction (and the reverse) over a "+
		"second 10 s transfer with no warm-up, per payload byte the receiver counted.\n\n"+
		"| path | direction | n | void | median Mbit/s | Q1–Q3 | p10–p90 | slow | dead | wire/payload data dir | reverse/payload |\n"+
		"|---|---|---|---|---|---|---|---|---|---|---|\n",
		time.Now().UTC().Format(time.RFC3339), strings.TrimSpace(string(commit)), p.RelayArgs, set.Sender, CPUSplit(), set.Measure)
	for _, path := range keep(MTUPaths()) {
		for _, kind := range []string{"down", "up"} {
			var good, data, reverse []float64
			voids, fails := 0, []string{}
			for i := 0; len(good) < n && i < 3*n; i++ {
				var g, d, r float64
				err := withSession(path, p, set, seeds(i), func(b *Bridge, s Session) error {
					res, err := measure(b, s, Job{Kind: kind, Warm: warmFor(path), Measure: set.Measure,
						Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender})
					if err != nil {
						return err
					}
					g = res.Mbit
					before := b.Health()
					res, err = Run(b, s, Job{Kind: kind, Measure: 10 * time.Second, Deadline: time.Minute, Sender: set.Sender})
					h := b.Health().Since(before)
					t.Logf("%s %s run %d: overhead transfer %.2f Mbit/s, %d B payload, wire up %d down %d, fragmented %d, oversize %d, err %v",
						path.Name, kind, i, res.Mbit, res.Bytes, h.UpBytes, h.DownBytes, h.Fragmented, h.Oversize, err)
					if err == nil && res.Bytes > 0 {
						fwd, back := h.DownBytes, h.UpBytes
						if kind == "up" {
							fwd, back = back, fwd
						}
						d, r = float64(fwd)/float64(res.Bytes), float64(back)/float64(res.Bytes)
					}
					return nil
				})
				run := result(g, err, 0)
				switch {
				case run.Harness != "":
					if strings.HasPrefix(run.Harness, "void: ") {
						voids++
					}
					t.Logf("%s %s run %d: rerun: %s", path.Name, kind, i, run.Harness)
					continue
				case run.Flag != "":
					fails = append(fails, run.Flag)
				}
				good = append(good, run.Value)
				if d > 0 {
					data, reverse = append(data, d), append(reverse, r)
				}
			}
			slices.Sort(good)
			slices.Sort(data)
			slices.Sort(reverse)
			slow, dead := 0, true
			for _, g := range good {
				if g < 10 {
					slow++
				}
				if g > 0.5 {
					dead = false
				}
			}
			// With no kept run (every run void or failed) deadness is unknown, not true.
			deadText := fmt.Sprint(dead)
			if len(good) == 0 {
				deadText = "n/a"
			}
			line := fmt.Sprintf("| %s | %s | %d | %d | %.2f | %.2f–%.2f | %.2f–%.2f | %d/%d | %s | %.4f | %.4f |",
				strings.SplitN(path.Name, ":", 2)[0], kind, len(good), voids, quantile(good, 0.5), quantile(good, 0.25),
				quantile(good, 0.75), quantile(good, 0.1), quantile(good, 0.9), slow, len(good), deadText,
				quantile(data, 0.5), quantile(reverse, 0.5))
			if len(fails) > 0 {
				line += fmt.Sprintf(" failures: %s", strings.Join(fails, "; "))
			}
			t.Log(line)
			md.WriteString(line + "\n")
		}
	}
	t.Log("\n" + md.String())
	if dir := os.Getenv("CUVEN_FIELDLAB_OUT"); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err == nil {
			_ = os.WriteFile(filepath.Join(dir, "mtu-baseline.md"), []byte(md.String()), 0o644)
		}
	}
}

// stubRow is a protocol a cell can be assembled with but never started (TestCellsJudge).
type stubRow struct {
	name string
	ref  bool
}

func (s stubRow) Name() string                   { return s.name }
func (s stubRow) Config() string                 { return "stub" }
func (s stubRow) Reference() bool                { return s.ref }
func (s stubRow) Start(*Bridge) (Session, error) { return Session{}, errors.New("stub") }

// TestCellsJudge (R5's blocker): page, bulk and RPM cells come back with the NotComparable Note when the reference
// row's runs are all void (a deferred judge ran after the cell was copied out, so the Note was lost).
func TestCellsJudge(t *testing.T) {
	savedPreflight, savedRun := preflight, runCell
	defer func() { preflight, runCell = savedPreflight, savedRun }()
	preflight = func(Path, []Protocol, Settings) map[string]string { return map[string]string{} }
	runCell = func(c *fieldlab.Cell, n, maxRuns int, seed func(int) uint64, _ fieldlab.Measure) {
		for k := range c.Rows {
			for i := range n {
				run := fieldlab.Run{Index: i, Seed: seed(i), Value: 1}
				if c.Rows[k].Reference {
					run = fieldlab.Run{Index: i, Seed: seed(i), Harness: "void: stub"}
				}
				c.Rows[k].Runs = append(c.Rows[k].Runs, run)
			}
		}
		c.Finish()
	}
	rows := []Protocol{stubRow{"ref", true}, stubRow{"other", false}}
	set := Settings{N: 10, MaxRuns: 10, Sender: "cubic", Measure: time.Second}
	path := symmetric("clean 20 Mbit/s 80 ms", 80*time.Millisecond, 20*mbit, 0, nil)
	for name, c := range map[string]fieldlab.Cell{
		"page": PageCell(path, rows, set),
		"bulk": BulkCell(path, rows, false, set),
		"rpm":  RPMCell(path, rows, set),
	} {
		if !strings.Contains(c.Note, NotComparable) {
			t.Errorf("%s cell: Note %q, want %q", name, c.Note, NotComparable)
		}
	}
	// Connect: the cold cell (its launch, wire and warm cells take each run's outcome from the cold run's measure,
	// which this stub never calls).
	if c := ConnectCells(path, rows, set)[0]; !strings.Contains(c.Note, NotComparable) {
		t.Errorf("%s: Note %q, want %q", c.Name, c.Note, NotComparable)
	}
}
