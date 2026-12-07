//go:build fieldlab && advlab && linux

package speedrows

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"slices"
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
	relayPath = relay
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

// relayPath is the cuven-wg-relay rows built, for the header's hashes.
var relayPath string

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

func header(bin string, protocols []speed.Protocol, set speed.Settings) string {
	var b strings.Builder
	host, _ := os.Hostname()
	fmt.Fprintf(&b, "Machine: %s, %d CPUs (tlab's container). Inner TCP sender: **%s**. n = %d, each run a fresh bridge, origin and session; "+
		"a run whose bridge overflowed or lagged (p99 > %v) is void.\n\nRows:\n\n", host, numCPU(), set.Sender, set.Runs, speed.MaxLagP99)
	for _, p := range protocols {
		fmt.Fprintf(&b, "- **%s**: %s\n", p.Name(), p.Config())
	}
	b.WriteString("\nBuilt at commit " + buildCommit + "; the binaries executed are listed at the end.\n")
	return b.String() + "\n"
}

// buildCommit is the checkout's commit when the test started (when go test built this binary).
var buildCommit = commit()

// footer lists every binary executed so far (SHA-256).
func footer() string {
	var b strings.Builder
	b.WriteString("\nExecuted binaries (SHA-256):\n\n")
	for _, l := range configs.HashLines(hashes()) {
		b.WriteString("- " + l + "\n")
	}
	return b.String()
}

// hashes are every executed binary's SHA-256: the pinned rivals, this test binary (its roles) and the relay.
func hashes() map[string]string {
	h := configs.ExecutedHashes()
	self, _ := os.Executable()
	h["speedrows.test (origin, driver, wg and solomon roles)"] = fileHash(self)
	if relayPath != "" {
		h["cuven-wg-relay"] = fileHash(relayPath)
	}
	return h
}

func fileHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unreadable"
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func commit() string {
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(out))
	if st, _ := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output(); len(bytes.TrimSpace(st)) > 0 {
		c += "+dirty"
	}
	return c
}

func numCPU() int {
	data, _ := os.ReadFile("/proc/cpuinfo")
	return strings.Count(string(data), "processor\t:")
}

// record is one table of a run, as written beside the Markdown (CUVEN_FIELDLAB_TABLE + ".json").
type record struct {
	Table    string            `json:"table"`
	Commit   string            `json:"commit"`
	Settings speed.Settings    `json:"settings"`
	Seeds    string            `json:"seeds"` // the bridge seeds of runs 0..n-1 (dns's cells: base + run)
	Binaries map[string]string `json:"binaries"`
	Cells    []cellJSON        `json:"cells"`
}

// cellJSON is a speed.Cell with its summary's NaN and ±Inf (no interval for n < 2; a censored quantile) as null.
type cellJSON struct {
	Protocol, Path string
	N, Failed      int
	Unit           string
	Mean, Lo, Hi   *float64
	P50, P95       *float64
	Min, Max       *float64
	Errs           []string
	Void           int
	LagP99Micros   int64
	Note           string `json:",omitempty"`
}

func finite(x float64) *float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return nil
	}
	return &x
}

func toJSON(c speed.Cell) cellJSON {
	s := c.Summary
	return cellJSON{Protocol: c.Protocol, Path: c.Path, N: s.N, Failed: s.Failed, Unit: s.Unit,
		Mean: finite(s.Mean), Lo: finite(s.Lo), Hi: finite(s.Hi), P50: finite(s.P50), P95: finite(s.P95),
		Min: finite(s.Min), Max: finite(s.Max), Errs: c.Errs, Void: c.Void, LagP99Micros: c.LagP99.Microseconds(), Note: c.Note}
}

var records []record

// add records one table's cells.
func add(bin, table string, set speed.Settings, seedBase int, cells map[[2]string]speed.Cell) {
	r := record{Table: table, Commit: buildCommit, Settings: set, Binaries: hashes(),
		Seeds: fmt.Sprintf("%d..%d", seedBase, seedBase+set.Runs-1)}
	keys := make([][2]string, 0, len(cells))
	for k := range cells {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return strings.Compare(a[1]+"\x00"+a[0], b[1]+"\x00"+b[0]) })
	for _, k := range keys {
		r.Cells = append(r.Cells, toJSON(cells[k]))
	}
	records = append(records, r)
}

func write(t *testing.T, text string) {
	if file := os.Getenv("CUVEN_FIELDLAB_TABLE"); file != "" {
		if err := os.WriteFile(file, []byte(text+footer()), 0o644); err != nil {
			t.Fatal(err)
		}
		data, err := json.MarshalIndent(records, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file+".json", append(data, '\n'), 0o644); err != nil {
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
		out.WriteString(header(bin, protocols, set))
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
				add(bin, fmt.Sprintf("Bulk goodput, %s", dir), set, 3000, cells)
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
			add(bin, "Page load", set, 1000, cells)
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
			add(bin, "Connect, cold", set, 2000, cold)
			add(bin, "Connect, cold, on the wire", set, 2000, wire)
			add(bin, "Connect, warm", set, 2000, warm)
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
			add(bin, "RPM under a bulk download", set, 4000, cells)
			out.WriteString(speed.Table("Round trips per minute under a bulk download (higher is better)", protocols, keep(speed.RPMPaths()), cells, 1, "RPM", 0))
			out.WriteString("\n")
			write(t, out.String())
		}
	}
	t.Log("\n" + out.String())
}
