//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

// keep filters paths by CUVEN_FIELDLAB_PATHS (comma-separated substrings of their names).
func keep(paths []Path) []Path {
	f := os.Getenv("CUVEN_FIELDLAB_PATHS")
	if f == "" {
		return paths
	}
	var out []Path
	for _, p := range paths {
		for _, part := range strings.Split(f, ",") {
			if strings.Contains(p.Name, part) {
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
	"queue. The 1400 B MTU cells give the client a 1400 B link and drop larger server packets without ICMP. A run the bridge limited (overflow; delivery lag p99 > 500 µs over ≥ 1000 packets; any lag > 50 ms; " +
	"more than 1 + span/10 s stalls of lag > 5 ms) is void and rerun, as is a run whose setup failed or whose requests did not reach " +
	"the origin from the row's own address. A protocol failure (a timeout, a refused connection) is kept at the " +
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
			voids(r), r.Flagged(), map[bool]string{true: " (capped)"}[r.Capped])
	}
}

// voids counts r's runs the bridge voided (rerun as harness failures).
func voids(r fieldlab.Row) int {
	n := 0
	for _, run := range r.Runs {
		if strings.HasPrefix(run.Harness, "void: ") {
			n++
		}
	}
	return n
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
			void[r.Protocol] += voids(r)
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
	// A 1280-byte path MTU: the client's kernel clamps TCP to it, so direct TCP downloads with nothing dropped, but
	// wireguard-go at MTU 1420 sends 1480-byte datagrams down, which are dropped and counted (a black hole).
	b2, err := StartBridge("h1", Path{Name: "mtu", MTU: 1280, Up: emulate.Config{Delay: 10 * time.Millisecond}, Down: emulate.Config{Delay: 10 * time.Millisecond}}, 1)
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
		t.Fatalf("direct TCP across a 1280 B path: %v, %v", r, err)
	}
	if h := b2.Health(); h.Oversize != 0 || h.MaxDown > 1280 {
		t.Fatalf("direct TCP: oversize %d, max down %d", h.Oversize, h.MaxDown)
	}
	w, err := BareWireGuard{}.Start(b2)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	_, _ = Run(b2, w, Job{Kind: "down", Warm: time.Second, Measure: time.Second, Deadline: 10 * time.Second})
	if h := b2.Health(); h.Oversize == 0 {
		t.Fatalf("wireguard-go at 1420: oversize %d, max down %d", h.Oversize, h.MaxDown)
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
	for _, c := range []struct {
		name string
		set  func(b *Bridge)
		void bool
	}{
		{"clean", func(b *Bridge) { fill(100_000, 50*time.Microsecond, b) }, false},
		{"one lag of 60 ms", func(b *Bridge) { fill(100_000, 0, b); fill(1, 60*time.Millisecond, b) }, true},
		{"one stall of 80 packets at 40 ms", func(b *Bridge) { fill(100_000, 0, b); fill(80, 40*time.Millisecond, b) }, false},
		{"three separate stalls in an instant", func(b *Bridge) {
			for range 3 {
				fill(1000, 0, b)
				fill(80, 6*time.Millisecond, b)
			}
		}, true},
		{"p99 of 600 µs", func(b *Bridge) { fill(97_000, 0, b); fill(3_000, 600*time.Microsecond, b) }, true},
		{"p99 of 400 µs", func(b *Bridge) { fill(97_000, 0, b); fill(3_000, 400*time.Microsecond, b) }, false},
		{"a short run's single 2 ms lag", func(b *Bridge) { fill(10, 0, b); fill(1, 2*time.Millisecond, b) }, false},
		{"overflow", func(b *Bridge) { fill(10, 0, b); b.health.overflow.Add(1) }, true},
	} {
		b := &Bridge{}
		before := b.Health()
		c.set(b)
		h := b.Health().Since(before)
		if got := h.Void() != ""; got != c.void {
			t.Errorf("%s: void %v (%q), want %v", c.name, got, h.Void(), c.void)
		}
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
