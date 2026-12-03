//go:build fieldlab && advlab && linux

package speedrows

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func TestMain(m *testing.M) {
	speed.RunRole() // the origin and driver roles re-execute this binary
	os.Exit(m.Run())
}

func requireLab(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("FIELDLAB_BIN")
	if os.Getenv("CUVEN_FIELDLAB") != "1" || bin == "" || os.Geteuid() != 0 {
		t.Skip("set CUVEN_FIELDLAB=1 and FIELDLAB_BIN and run as root")
	}
	return bin
}

// rows are dns's rows from this checkout (speed_test.go's fieldRows: Direct, WireGuard, Solomon's two carriers),
// so every row runs on one machine, and the rivals FIELDLAB_RIVALS names (default Hysteria 2 Brutal at the line
// rate and BBR, TUIC). "hysteria2-brutal*2" is Brutal stating twice the line rate.
func rows(t *testing.T, bin string) []speed.Protocol {
	relay, err := speed.BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out := []speed.Protocol{speed.Direct{}, speed.BareWireGuard{}, speed.Solomon{Carrier: "https3", Relay: relay}, speed.Solomon{Carrier: "tcp", Relay: relay}}
	if os.Getenv("FIELDLAB_REFERENCE") == "0" {
		out = nil
	}
	list := os.Getenv("FIELDLAB_RIVALS")
	if list == "" {
		list = "hysteria2-brutal,hysteria2-bbr,tuic-v5"
	}
	for _, name := range strings.Split(list, ",") {
		p, scale := name, 1
		if base, s, ok := strings.Cut(name, "*"); ok {
			p = base
			scale, _ = strconv.Atoi(s)
		}
		if err := Available(configs.Protocol(p), bin); err != nil {
			t.Logf("%s: %v (row skipped)", name, err)
			continue
		}
		out = append(out, Rival{Protocol: configs.Protocol(p), Bin: bin, Scale: scale, LogDir: os.Getenv("FIELDLAB_KEEP")})
	}
	return out
}

// settings, keep and header mirror speed_test.go's (unexported there).
func settings() []speed.Settings {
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
	var out []speed.Settings
	for _, s := range senders {
		out = append(out, speed.Settings{Runs: runs, Sender: strings.TrimSpace(s), Measure: measure})
	}
	return out
}

func keep(paths []speed.Path) []speed.Path {
	f := os.Getenv("CUVEN_FIELDLAB_PATHS")
	if f == "" {
		return paths
	}
	var out []speed.Path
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

func header(protocols []speed.Protocol, set speed.Settings) string {
	var b strings.Builder
	host, _ := os.Hostname()
	fmt.Fprintf(&b, "Machine: %s, %d CPUs (tlab's container). Inner TCP sender: **%s**. n = %d, each run a fresh bridge, origin and session; "+
		"a run whose bridge overflowed or lagged (p99 > %v) is void.\n\nRows:\n\n", host, numCPU(), set.Sender, set.Runs, speed.MaxLagP99)
	for _, p := range protocols {
		fmt.Fprintf(&b, "- **%s**: %s\n", p.Name(), p.Config())
	}
	return b.String() + "\n"
}

func numCPU() int {
	data, _ := os.ReadFile("/proc/cpuinfo")
	return strings.Count(string(data), "processor\t:")
}

func write(t *testing.T, text string) {
	if file := os.Getenv("CUVEN_FIELDLAB_TABLE"); file != "" {
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRivalTables runs dns's cells over the reference rows and the rivals, on this machine. CUVEN_FIELDLAB_CELLS
// picks page, connect, bulk and/or rpm (comma-separated; default page,connect); CUVEN_FIELDLAB_PATHS keeps matching
// paths; CUVEN_FIELDLAB_TABLE names the output file (rewritten after every table).
func TestRivalTables(t *testing.T) {
	bin := requireLab(t)
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	if which == "" {
		which = "page,connect"
	}
	want := func(c string) bool { return strings.Contains(","+which+",", ","+c+",") }
	protocols := rows(t, bin)
	var out strings.Builder
	for _, set := range settings() {
		out.WriteString(header(protocols, set))
		if want("bulk") {
			for _, up := range []bool{false, true} {
				dir := map[bool]string{false: "download", true: "upload (counted at the receiver)"}[up]
				cells := map[[2]string]speed.Cell{}
				for _, path := range keep(speed.BulkPaths()) {
					for _, p := range protocols {
						c := speed.BulkCell(path, p, up, set)
						cells[[2]string{c.Protocol, c.Path}] = c
						t.Logf("bulk %s %s / %s: %s; lag p99 ≤ %v, %d void %v", dir, c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.LagP99, c.Void, c.Errs)
					}
				}
				out.WriteString(speed.Table(fmt.Sprintf("Bulk goodput, %s, %v after a warm-up of max(5 s, 20 RTT)", dir, set.Measure), protocols, keep(speed.BulkPaths()), cells, 1, "Mbit/s", 2))
				out.WriteString("\n")
				write(t, out.String())
			}
		}
		if want("page") {
			cells := map[[2]string]speed.Cell{}
			for _, path := range keep(speed.PagePaths()) {
				for _, p := range protocols {
					c := speed.PageCell(path, p, set)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("page %s / %s: %s; lag p99 ≤ %v, %d void %v", c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.LagP99, c.Void, c.Errs)
				}
			}
			out.WriteString(speed.Table("Page load, 50 hosts, 1–200 KB each, 20 Mbit/s, time to all bytes", protocols, keep(speed.PagePaths()), cells, 1, "s", 2))
			out.WriteString("\n")
			write(t, out.String())
		}
		if want("connect") {
			cold, wire, warm := map[[2]string]speed.Cell{}, map[[2]string]speed.Cell{}, map[[2]string]speed.Cell{}
			for _, path := range keep(speed.ConnectPaths()) {
				for _, p := range protocols {
					r := speed.ConnectCells(path, p, set)
					k := [2]string{p.Name(), path.Name}
					cold[k], wire[k], warm[k] = r.Cold, r.Wire, r.Warm
					t.Logf("connect %s / %s: cold %s wire %s warm %s %v", p.Name(), path.Name, r.Cold.Summary.Fmt(1000, 0), r.Wire.Summary.Fmt(1000, 0), r.Warm.Summary.Fmt(1000, 0), r.Cold.Errs)
				}
			}
			paths := keep(speed.ConnectPaths())
			out.WriteString(speed.Table("Connect, cold: client launch to the first inner response byte", protocols, paths, cold, 1000, "ms", 0))
			out.WriteString("\n")
			out.WriteString(speed.Table("Connect, cold, on the wire: the client's first packet to the first inner response byte", protocols, paths, wire, 1000, "ms", 0))
			out.WriteString("\n")
			out.WriteString(speed.Table("Connect, warm: a new inner connection on the running tunnel", protocols, paths, warm, 1000, "ms", 0))
			out.WriteString("\n")
			write(t, out.String())
		}
		if want("rpm") {
			cells := map[[2]string]speed.Cell{}
			for _, path := range keep(speed.RPMPaths()) {
				for _, p := range protocols {
					c := speed.RPMCell(path, p, set)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("rpm %s / %s: %s; %s; lag p99 ≤ %v, %d void %v", c.Protocol, c.Path, c.Summary.Fmt(1, 0), c.Note, c.LagP99, c.Void, c.Errs)
				}
			}
			out.WriteString(speed.Table("Round trips per minute under a bulk download (higher is better)", protocols, keep(speed.RPMPaths()), cells, 1, "RPM", 0))
			out.WriteString("\n")
			write(t, out.String())
		}
	}
	t.Log("\n" + out.String())
}
