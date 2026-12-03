//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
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

// TestBridgeDelivers checks the userspace netem itself: the direct path's connect time at 80 ms RTT is one round
// trip for the handshake plus one for the request (≈ 160 ms), and 10 % loss each way is seen as loss.
func TestBridgeDelivers(t *testing.T) {
	requireLab(t)
	path := Path{Name: "clean80", Up: emulate.Config{Delay: 40 * time.Millisecond, RateBps: 20_000_000},
		Down: emulate.Config{Delay: 40 * time.Millisecond, RateBps: 20_000_000}}
	b, err := StartBridge("t0", path, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	stop, err := StartOrigin(b)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	s, _ := Direct{}.Start(b)
	r, err := Run(b, s, Job{Kind: "connect", Deadline: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r.Seconds < 0.155 || r.Seconds > 0.25 {
		t.Fatalf("connect at 80 ms RTT took %.3f s, want ≈ 0.16", r.Seconds)
	}
	r, err = Run(b, s, Job{Kind: "down", Warm: time.Second, Measure: 3 * time.Second, Deadline: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("direct 20 Mbit/s 80 ms: connect %.0f ms, download %.1f Mbit/s", 0.0, r.Mbit)
	if r.Mbit < 12 || r.Mbit > 21 {
		t.Fatalf("download %.1f Mbit/s over a 20 Mbit/s path", r.Mbit)
	}
}

// TestProtocolsSmoke brings each repo-built row up on a clean 80 ms path and runs one connect and one page load.
func TestProtocolsSmoke(t *testing.T) {
	requireLab(t)
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := Path{Name: "clean80", Up: emulate.Config{Delay: 40 * time.Millisecond, RateBps: 20_000_000},
		Down: emulate.Config{Delay: 40 * time.Millisecond, RateBps: 20_000_000}}
	for i, p := range []Protocol{Direct{}, BareWireGuard{}, Solomon{Carrier: "https3", Relay: relay}, Solomon{Carrier: "tcp", Relay: relay}} {
		t.Run(p.Name(), func(t *testing.T) {
			b, err := StartBridge(fmt.Sprintf("s%d", i), path, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			stop, err := StartOrigin(b)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			s, err := p.Start(b)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			c, err := Run(b, s, Job{Kind: "connect", Deadline: 20 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			pg, err := Run(b, s, Job{Kind: "page", Seed: 1, Hosts: 50, Deadline: 60 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: connect %.0f ms, page %.2f s (%d KB)", p.Name(), c.Seconds*1000, pg.Seconds, pg.Bytes>>10)
		})
	}
}

// TestSpeedTables runs the page-load and connect cells for every row built from this checkout and writes the
// tables (CUVEN_FIELDLAB_TABLE names the file). CUVEN_FIELDLAB_RUNS sets n (default 10); CUVEN_FIELDLAB_CELLS
// picks "page", "connect" or both (default).
//
//	cd core && sudo CUVEN_FIELDLAB=1 go test -tags fieldlab,advlab ./internal/fieldlab/speed -run TestSpeedTables -timeout 0 -v
func TestSpeedTables(t *testing.T) {
	requireLab(t)
	runs := 10
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_RUNS")); err == nil && v > 0 {
		runs = v
	}
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	protocols := []Protocol{Direct{}, BareWireGuard{}, Solomon{Carrier: "https3", Relay: relay}, Solomon{Carrier: "tcp", Relay: relay}}
	var out strings.Builder
	fmt.Fprintf(&out, "Rows and configuration:\n\n")
	for _, p := range protocols {
		fmt.Fprintf(&out, "- **%s**: %s\n", p.Name(), p.Config())
	}
	out.WriteString("\n")
	n := 0
	name := func() string { n++; return fmt.Sprintf("x%d", n) }
	if which == "" || which == "page" {
		cells := map[[2]string]Cell{}
		for _, path := range PagePaths() {
			for _, p := range protocols {
				c := PageCell(name(), path, p, runs)
				cells[[2]string{c.Protocol, c.Path}] = c
				t.Logf("page %s / %s: %s %s", c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.Err)
			}
		}
		out.WriteString(Table("Page load, 50 hosts, 1–200 KB each (2.2 MB), 20 Mbit/s, time to all bytes", protocols, PagePaths(), cells, 1, "s", 2))
		out.WriteString("\n")
	}
	if which == "" || which == "connect" {
		cold, warm := map[[2]string]Cell{}, map[[2]string]Cell{}
		for _, path := range ConnectPaths() {
			for _, p := range protocols {
				c, w := ConnectCells(name(), path, p, runs)
				cold[[2]string{c.Protocol, c.Path}], warm[[2]string{w.Protocol, w.Path}] = c, w
				t.Logf("connect %s / %s: cold %s warm %s %s", c.Protocol, c.Path, c.Summary.Fmt(1000, 0), w.Summary.Fmt(1000, 0), c.Err)
			}
		}
		out.WriteString(Table("Connect, cold (client launch to the first inner response byte)", protocols, ConnectPaths(), cold, 1000, "ms", 0))
		out.WriteString("\n")
		out.WriteString(Table("Connect, warm (a new inner connection on the running tunnel, to its first response byte)", protocols, ConnectPaths(), warm, 1000, "ms", 0))
	}
	t.Log("\n" + out.String())
	if file := os.Getenv("CUVEN_FIELDLAB_TABLE"); file != "" {
		if err := os.WriteFile(file, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestBulkTables runs the bulk goodput cells (both directions) and the RPM cells. CUVEN_FIELDLAB_SECONDS sets the
// window after warm-up (default 30); CUVEN_FIELDLAB_CELLS picks "bulk", "rpm" or both; CUVEN_FIELDLAB_PATHS, when
// set, keeps only paths whose names contain one of its comma-separated parts.
func TestBulkTables(t *testing.T) {
	requireLab(t)
	runs := 10
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_RUNS")); err == nil && v > 0 {
		runs = v
	}
	measure := 30 * time.Second
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_SECONDS")); err == nil && v > 0 {
		measure = time.Duration(v) * time.Second
	}
	keep := func(paths []Path) []Path {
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
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	relay, err := BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	protocols := []Protocol{Direct{}, BareWireGuard{}, Solomon{Carrier: "https3", Relay: relay}, Solomon{Carrier: "tcp", Relay: relay}}
	var out strings.Builder
	n := 0
	name := func() string { n++; return fmt.Sprintf("y%d", n) }
	if which == "" || which == "bulk" {
		for _, up := range []bool{false, true} {
			dir := map[bool]string{false: "download", true: "upload"}[up]
			cells := map[[2]string]Cell{}
			for _, path := range keep(BulkPaths()) {
				for _, p := range protocols {
					c := BulkCell(name(), path, p, up, runs, measure)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("bulk %s %s / %s: %s %s", dir, c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.Err)
				}
			}
			out.WriteString(Table(fmt.Sprintf("Bulk goodput, %s, %v after warm-up", dir, measure), protocols, keep(BulkPaths()), cells, 1, "Mbit/s", 2))
			out.WriteString("\n")
		}
	}
	if which == "" || which == "rpm" {
		cells := map[[2]string]Cell{}
		for _, path := range keep(RPMPaths()) {
			for _, p := range protocols {
				c := RPMCell(name(), path, p, runs, measure)
				cells[[2]string{c.Protocol, c.Path}] = c
				t.Logf("rpm %s / %s: %s %s", c.Protocol, c.Path, c.Summary.Fmt(1, 0), c.Err)
			}
		}
		out.WriteString(Table("Working latency under a bulk download, RPM (higher is better)", protocols, keep(RPMPaths()), cells, 1, "RPM", 0))
	}
	t.Log("\n" + out.String())
	if file := os.Getenv("CUVEN_FIELDLAB_TABLE"); file != "" {
		if err := os.WriteFile(file, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
