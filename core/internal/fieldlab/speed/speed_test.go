//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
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
// their rate both ways, at 20 and 200 ms; and the bridge's own lag stays under MaxLagP99 with no overflow.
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
			before := b.Health()
			r, err := Run(b, s, Job{Kind: kind, Warm: max(3*time.Second, 20*line.rtt), Measure: 5 * time.Second, Deadline: time.Minute, Sender: "cubic"})
			if err != nil {
				t.Fatal(err)
			}
			h := b.Health().Since(before)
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
	return []Protocol{Direct{}, BareWireGuard{}, BareWireGuard{MTU: 1280},
		Solomon{Carrier: "https3", Relay: relay}, Solomon{Carrier: "tcp", Relay: relay}}
}

// settings reads n, the senders and the bulk window from the environment: CUVEN_FIELDLAB_RUNS (default 10),
// CUVEN_FIELDLAB_SENDERS (comma-separated of reno, cubic, bbr; default cubic, the iOS sender) and
// CUVEN_FIELDLAB_SECONDS (default 30).
func settings() []Settings {
	runs := 10
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_RUNS")); err == nil && v > 0 {
		runs = v
	}
	measure := 30 * time.Second
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_SECONDS")); err == nil && v > 0 {
		measure = time.Duration(v) * time.Second
	}
	senders := strings.Split(os.Getenv("CUVEN_FIELDLAB_SENDERS"), ",")
	if senders[0] == "" {
		senders = []string{"cubic"}
	}
	var out []Settings
	for _, s := range senders {
		out = append(out, Settings{Runs: runs, Sender: strings.TrimSpace(s), Measure: measure})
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

func header(protocols []Protocol, set Settings) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Inner TCP sender: **%s** (set per socket on the origin and the driver). n = %d, each run a fresh bridge, origin and session. "+
		"Bridge: userspace netem over two netns and TUNs (advlab/emulate); a run where the bridge overflowed or its delivery lag p99 exceeded %v is void. "+
		"Failed runs count as never finishing in p50/p95; the mean and CI are over completed runs, and a cell with failures supports no lead claim. "+
		"At n = 10, p95 lies between the two largest runs.\n\nRows:\n\n",
		set.Sender, set.Runs, MaxLagP99)
	for _, p := range protocols {
		fmt.Fprintf(&b, "- **%s**: %s\n", p.Name(), p.Config())
	}
	b.WriteString("\n")
	return b.String()
}

func writeTable(t *testing.T, text string) {
	t.Log("\n" + text)
	if file := os.Getenv("CUVEN_FIELDLAB_TABLE"); file != "" {
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSpeedTables runs the page-load and connect cells. CUVEN_FIELDLAB_CELLS picks "page", "connect" or both.
//
//	cd core && CUVEN_FIELDLAB=1 go test -tags fieldlab,advlab ./internal/fieldlab/speed -run TestSpeedTables -timeout 0 -v
func TestSpeedTables(t *testing.T) {
	requireLab(t)
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	protocols := fieldRows(t)
	var out strings.Builder
	var pageBytes int
	for _, s := range PageSizes(1, 50) {
		pageBytes += s
	}
	for _, set := range settings() {
		out.WriteString(header(protocols, set))
		if which == "" || which == "page" {
			cells := map[[2]string]Cell{}
			for _, path := range keep(PagePaths()) {
				for _, p := range protocols {
					c := PageCell(path, p, set)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("page %s / %s: %s; bridge lag p99 ≤ %v, %d void %v", c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.LagP99, c.Void, c.Errs)
				}
			}
			out.WriteString(Table(fmt.Sprintf("Page load, 50 hosts, 1–200 KB each (%.2f MB), 20 Mbit/s, time to all bytes", float64(pageBytes)/1e6),
				protocols, keep(PagePaths()), cells, 1, "s", 2))
			out.WriteString("\n")
		}
		if which == "" || which == "connect" {
			cold, launch, wire, warm := map[[2]string]Cell{}, map[[2]string]Cell{}, map[[2]string]Cell{}, map[[2]string]Cell{}
			for _, path := range keep(ConnectPaths()) {
				for _, p := range protocols {
					r := ConnectCells(path, p, set)
					k := [2]string{p.Name(), path.Name}
					cold[k], launch[k], wire[k], warm[k] = r.Cold, r.Launch, r.Wire, r.Warm
					t.Logf("connect %s / %s: cold %s (launch %s, wire %s) warm %s %v", p.Name(), path.Name, r.Cold.Summary.Fmt(1000, 0),
						r.Launch.Summary.Fmt(1000, 0), r.Wire.Summary.Fmt(1000, 0), r.Warm.Summary.Fmt(1000, 0), r.Cold.Errs)
				}
			}
			paths := keep(ConnectPaths())
			out.WriteString(Table("Connect, cold: client launch to the first inner response byte (a fresh client process, no session state)", protocols, paths, cold, 1000, "ms", 0))
			out.WriteString("\n")
			out.WriteString(Table("Connect, cold, on the wire: the client's first packet to the first inner response byte", protocols, paths, wire, 1000, "ms", 0))
			out.WriteString("\n")
			out.WriteString(Table("Connect, cold, launch to ready (process start; for Solomon also its handshake and the engine's 100 ms handshake poll)", protocols, paths, launch, 1000, "ms", 0))
			out.WriteString("\n")
			out.WriteString(Table("Connect, warm: a new inner connection on the running tunnel, to its first response byte", protocols, paths, warm, 1000, "ms", 0))
			out.WriteString("\n")
		}
	}
	writeTable(t, out.String())
}

// TestBulkTables runs the bulk goodput cells (both directions) and the RPM cells. CUVEN_FIELDLAB_CELLS picks "bulk"
// or "rpm"; CUVEN_FIELDLAB_PATHS keeps only matching paths.
func TestBulkTables(t *testing.T) {
	requireLab(t)
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	protocols := fieldRows(t)
	var out strings.Builder
	for _, set := range settings() {
		out.WriteString(header(protocols, set))
		if which == "" || which == "bulk" {
			for _, up := range []bool{false, true} {
				dir := map[bool]string{false: "download", true: "upload (counted at the receiver)"}[up]
				cells := map[[2]string]Cell{}
				for _, path := range keep(BulkPaths()) {
					for _, p := range protocols {
						c := BulkCell(path, p, up, set)
						cells[[2]string{c.Protocol, c.Path}] = c
						t.Logf("bulk %s %s / %s: %s; bridge lag p99 ≤ %v, %d void %v", dir, c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.LagP99, c.Void, c.Errs)
					}
				}
				out.WriteString(Table(fmt.Sprintf("Bulk goodput, %s, %v after a warm-up of max(5 s, 20 RTT)", dir, set.Measure), protocols, keep(BulkPaths()), cells, 1, "Mbit/s", 2))
				out.WriteString("\n")
			}
		}
		if which == "" || which == "rpm" {
			cells := map[[2]string]Cell{}
			for _, path := range keep(RPMPaths()) {
				for _, p := range protocols {
					c := RPMCell(path, p, set)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("rpm %s / %s: %s; %s; bridge lag p99 ≤ %v, %d void %v", c.Protocol, c.Path, c.Summary.Fmt(1, 0), c.Note, c.LagP99, c.Void, c.Errs)
				}
			}
			out.WriteString(Table("Round trips per minute under a bulk download (application RTT on an idle connection; higher is better)", protocols, keep(RPMPaths()), cells, 1, "RPM", 0))
			out.WriteString("\n")
		}
	}
	writeTable(t, out.String())
}
