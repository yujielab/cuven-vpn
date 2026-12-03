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

// rows returns the table's rows: dns's reference rows from this checkout (Direct, WireGuard, Solomon's two
// carriers) and the rivals FIELDLAB_RIVALS names (default Hysteria 2 Brutal and BBR, TUIC). rate makes the row
// for one path (Brutal states the path's rate).
func rows(t *testing.T, bin string) (names []speed.Protocol, at func(p speed.Protocol, path speed.Path) speed.Protocol) {
	relay, err := speed.BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	names = []speed.Protocol{speed.Direct{}, speed.BareWireGuard{}, speed.Solomon{Carrier: "https3", Relay: relay}, speed.Solomon{Carrier: "tcp", Relay: relay}}
	list := os.Getenv("FIELDLAB_RIVALS")
	if list == "" {
		list = "hysteria2-brutal,hysteria2-bbr,tuic-v5"
	}
	for _, p := range strings.Split(list, ",") {
		if err := Available(configs.Protocol(p), bin); err != nil {
			t.Logf("%s: %v (row skipped)", p, err)
			continue
		}
		names = append(names, Rival{Protocol: configs.Protocol(p), Bin: bin, LogDir: os.Getenv("FIELDLAB_KEEP")})
	}
	at = func(p speed.Protocol, path speed.Path) speed.Protocol {
		if r, ok := p.(Rival); ok {
			r.UpMbps, r.DownMbps = int(path.Up.RateBps/1_000_000), int(path.Down.RateBps/1_000_000)
			if r.LogDir != "" {
				r.LogDir = fmt.Sprintf("%s/%s-%s", r.LogDir, r.Protocol, strings.ReplaceAll(path.Name, " ", "_"))
			}
			return r
		}
		return p
	}
	return names, at
}

func header(protocols []speed.Protocol) string {
	var out strings.Builder
	fmt.Fprintf(&out, "Rows and configuration:\n\n")
	for _, p := range protocols {
		fmt.Fprintf(&out, "- **%s**: %s\n", p.Name(), p.Config())
	}
	return out.String() + "\n"
}

// TestRivalTables runs dns's page-load, connect, bulk and RPM cells over the rivals and the reference rows on this
// machine. CUVEN_FIELDLAB_RUNS sets n (default 10), CUVEN_FIELDLAB_SECONDS the bulk window (default 30),
// CUVEN_FIELDLAB_CELLS picks page, connect, bulk and/or rpm (comma-separated; default page,connect), and
// CUVEN_FIELDLAB_TABLE names the output file.
func TestRivalTables(t *testing.T) {
	bin := requireLab(t)
	runs := 10
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_RUNS")); err == nil && v > 0 {
		runs = v
	}
	measure := 30 * time.Second
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_SECONDS")); err == nil && v > 0 {
		measure = time.Duration(v) * time.Second
	}
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	if which == "" {
		which = "page,connect"
	}
	want := func(c string) bool { return strings.Contains(","+which+",", ","+c+",") }
	protocols, at := rows(t, bin)
	out := &strings.Builder{}
	out.WriteString(header(protocols))
	n := 0
	name := func() string { n++; return fmt.Sprintf("r%d", n) }
	flush := func() {
		if file := os.Getenv("CUVEN_FIELDLAB_TABLE"); file != "" {
			os.WriteFile(file, []byte(out.String()), 0o644)
		}
	}
	if want("page") {
		cells := map[[2]string]speed.Cell{}
		for _, path := range speed.PagePaths() {
			for _, p := range protocols {
				c := speed.PageCell(name(), path, at(p, path), runs)
				cells[[2]string{c.Protocol, c.Path}] = c
				t.Logf("page %s / %s: %s %s", c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.Err)
			}
		}
		out.WriteString(speed.Table("Page load, 50 hosts, 1–200 KB each (2.2 MB), 20 Mbit/s, time to all bytes", protocols, speed.PagePaths(), cells, 1, "s", 2))
		out.WriteString("\n")
		flush()
	}
	if want("connect") {
		cold, warm := map[[2]string]speed.Cell{}, map[[2]string]speed.Cell{}
		for _, path := range speed.ConnectPaths() {
			for _, p := range protocols {
				c, w := speed.ConnectCells(name(), path, at(p, path), runs)
				cold[[2]string{c.Protocol, c.Path}], warm[[2]string{w.Protocol, w.Path}] = c, w
				t.Logf("connect %s / %s: cold %s warm %s %s", c.Protocol, c.Path, c.Summary.Fmt(1000, 0), w.Summary.Fmt(1000, 0), c.Err)
			}
		}
		out.WriteString(speed.Table("Connect, cold (client launch to the first inner response byte)", protocols, speed.ConnectPaths(), cold, 1000, "ms", 0))
		out.WriteString("\n")
		out.WriteString(speed.Table("Connect, warm (a new inner connection on the running tunnel, to its first response byte)", protocols, speed.ConnectPaths(), warm, 1000, "ms", 0))
		out.WriteString("\n")
		flush()
	}
	if want("bulk") {
		for _, up := range []bool{false, true} {
			dir := map[bool]string{false: "download", true: "upload"}[up]
			cells := map[[2]string]speed.Cell{}
			for _, path := range speed.BulkPaths() {
				for _, p := range protocols {
					c := speed.BulkCell(name(), path, at(p, path), up, runs, measure)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("bulk %s %s / %s: %s %s", dir, c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.Err)
				}
			}
			out.WriteString(speed.Table(fmt.Sprintf("Bulk goodput, %s, %v after warm-up", dir, measure), protocols, speed.BulkPaths(), cells, 1, "Mbit/s", 2))
			out.WriteString("\n")
			flush()
		}
	}
	if want("rpm") {
		cells := map[[2]string]speed.Cell{}
		for _, path := range speed.RPMPaths() {
			for _, p := range protocols {
				c := speed.RPMCell(name(), path, at(p, path), runs, measure)
				cells[[2]string{c.Protocol, c.Path}] = c
				t.Logf("rpm %s / %s: %s %s", c.Protocol, c.Path, c.Summary.Fmt(1, 0), c.Err)
			}
		}
		out.WriteString(speed.Table("Working latency under a bulk download, RPM (higher is better)", protocols, speed.RPMPaths(), cells, 1, "RPM", 0))
		flush()
	}
	t.Log("\n" + out.String())
}
