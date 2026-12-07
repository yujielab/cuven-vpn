//go:build fieldlab && advlab && linux

package speedrows

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func TestMain(m *testing.M) {
	speed.RunRole() // the origin, driver, wg and solomon roles re-execute this binary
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

// buildCommit is the checkout's commit when the test started (when go test built this binary).
var buildCommit = func() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(out))
	if st, _ := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output(); len(strings.TrimSpace(string(st))) > 0 {
		c += "+dirty"
	}
	return c
}()

// rows are dns's rows from this checkout (speed_test.go's fieldRows: Solomon's two carriers, Solomon HTTPS/3 the
// reference, WireGuard, direct) unless FIELDLAB_REFERENCE=0 (none) or wg (WireGuard only), and the rivals FIELDLAB_RIVALS names (default all
// that have binaries; "hysteria2-brutal*2" is Brutal stating twice the line rate).
func rows(t *testing.T, bin string) []speed.Protocol {
	var out []speed.Protocol
	if os.Getenv("FIELDLAB_REFERENCE") == "wg" { // only dns's iOS-like WireGuard row (NoOffloadBind)
		out = append(out, speed.BareWireGuard{})
	} else if os.Getenv("FIELDLAB_REFERENCE") != "0" {
		relay, err := speed.BuildRelay(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, speed.Solomon{Carrier: "https3", Relay: relay}, speed.Solomon{Carrier: "tcp", Relay: relay},
			speed.BareWireGuard{}, speed.Direct{})
	}
	list := os.Getenv("FIELDLAB_RIVALS")
	if list == "" {
		var names []string
		for _, p := range configs.All {
			names = append(names, string(p))
		}
		list = strings.Join(names, ",")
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

// settings mirror speed_test.go's: CUVEN_FIELDLAB_RUNS (n, default fieldlab.MinRuns; MaxRuns 3n),
// CUVEN_FIELDLAB_SENDERS (default cubic,bbr), CUVEN_FIELDLAB_SECONDS (the bulk window, default 30).
func settings() []speed.Settings {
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
	var out []speed.Settings
	for _, s := range senders {
		out = append(out, speed.Settings{N: n, MaxRuns: 3 * n, Sender: strings.TrimSpace(s), Measure: measure})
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
			if strings.Contains(p.Name, part) || part == "access-1400" && p.ClientLink {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func diagnostics(set speed.Settings) []string {
	var d []string
	for _, v := range []string{"CUVEN_FIELDLAB_PATHS", "CUVEN_FIELDLAB_SECONDS", "FIELDLAB_RIVALS", "FIELDLAB_REFERENCE"} {
		if os.Getenv(v) != "" {
			d = append(d, v+"="+os.Getenv(v))
		}
	}
	if set.N < fieldlab.MinRuns {
		d = append(d, fmt.Sprintf("n=%d < %d", set.N, fieldlab.MinRuns))
	}
	return d
}

const method = "dns's speed cells (core/internal/fieldlab/speed: fresh bridge, origin and session per run; rows paired " +
	"by run index and seed; clean-path preflight per row, a row that does not connect there is not run; void rules and " +
	"the NOT COMPARABLE judgement as in speed_test.go) over tlab's rivals (core/internal/fieldlab/configs, each " +
	"configured as its documentation recommends, cited per row) beside dns's rows, all on tlab's container. Rivals' " +
	"clients run with QUIC_GO_DISABLE_GSO=true. The wireguard-go and amneziawg-go rivals are the rival binary with its " +
	"own Linux offloads (not iOS-like), as shipped on Linux, unpatched; the iOS-like WireGuard reference for parity is " +
	"dns's WireGuard row (vendored wireguard-go with fieldlab.NewNoOffloadBind). Row.Binary is the SHA-256 of the binary " +
	"carrying the row's traffic (the rival's client; the runner itself for dns's rows), Row.Harness that of this test " +
	"binary; every executed rival binary is listed at the end."

// stamp fills each row's Binary and Harness and lists the executed rival binaries in the method.
func stamp(sc *fieldlab.Scorecard, protocols []speed.Protocol) {
	self, _ := os.Executable()
	harness := fileSHA256(self)
	binaries := map[string]string{}
	for _, p := range protocols {
		if r, ok := p.(Rival); ok {
			binaries[p.Name()] = r.Binary()
		}
	}
	for i := range sc.Cells {
		for j := range sc.Cells[i].Rows {
			row := &sc.Cells[i].Rows[j]
			row.Harness = harness
			if b, ok := binaries[row.Protocol]; ok {
				row.Binary = b
			} else {
				row.Binary = harness
			}
		}
	}
	sc.Method = method + " Executed rival binaries (SHA-256): " + strings.Join(configs.HashLines(configs.ExecutedHashes()), "; ") + "."
}

func write(t *testing.T, sc *fieldlab.Scorecard, protocols []speed.Protocol, name string) {
	sc.Machine.EndLoad()
	stamp(sc, protocols)
	for _, c := range sc.Cells {
		if i := strings.Index(c.Note, speed.NotComparable); i >= 0 {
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
		t.Logf("%s | %s: mean %.3f [%.3f, %.3f] median %.3f n=%d, %d harness reruns (%d void), %d flagged", c.Name,
			r.Protocol, r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, r.Summary.Median, r.Summary.N, r.Failed(), speed.Voids(r), r.Flagged())
	}
}

// TestRivalTables runs dns's cells over dns's rows and the rivals, one scorecard per sender set.
// CUVEN_FIELDLAB_CELLS picks among page, connect, bulk and rpm (comma-separated; default all); CUVEN_FIELDLAB_PATHS
// keeps matching paths; CUVEN_FIELDLAB_OUT is the output directory.
func TestRivalTables(t *testing.T) {
	bin := requireLab(t)
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	want := func(c string) bool { return which == "" || strings.Contains(","+which+",", ","+c+",") }
	protocols := rows(t, bin)
	configs.ResetExecuted()
	for _, set := range settings() {
		sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: buildCommit, When: time.Now(),
			Machine: fieldlab.ThisMachine(), Diagnostics: diagnostics(set)}
		if want("page") {
			for _, path := range keep(speed.PagePaths()) {
				c := speed.PageCell(path, protocols, set)
				logCell(t, c)
				sc.Cells = append(sc.Cells, c)
			}
		}
		if want("connect") {
			for _, path := range keep(speed.ConnectPaths()) {
				for _, c := range speed.ConnectCells(path, protocols, set) {
					logCell(t, c)
					sc.Cells = append(sc.Cells, c)
				}
			}
		}
		if want("bulk") {
			for _, up := range []bool{false, true} {
				for _, path := range keep(speed.BulkPaths()) {
					c := speed.BulkCell(path, protocols, up, set)
					logCell(t, c)
					sc.Cells = append(sc.Cells, c)
				}
			}
		}
		if want("rpm") {
			for _, path := range keep(speed.RPMPaths()) {
				c := speed.RPMCell(path, protocols, set)
				logCell(t, c)
				sc.Cells = append(sc.Cells, c)
			}
		}
		write(t, sc, protocols, "rivals-"+set.Sender)
	}
}
