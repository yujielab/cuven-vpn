//go:build fieldlab && advlab && linux

package cost

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func bin(t *testing.T) string {
	if os.Getenv("CUVEN_FIELDLAB") == "" {
		t.Skip("CUVEN_FIELDLAB not set: run through romelab/run.sh's wrapper")
	}
	b := os.Getenv("FIELDLAB_BIN")
	if b == "" {
		b = "/tmp/romelab-bin"
	}
	return b
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// outDir is where a test writes its raw JSON (COST_OUT).
func outDir(t *testing.T) string {
	d := os.Getenv("COST_OUT")
	if d == "" {
		d = t.TempDir()
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func writeJSON(t *testing.T, name string, v any) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir(t), name), append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func path(name string, mbit int, rtt time.Duration) speed.Path {
	c := emulate.Config{Delay: rtt / 2, RateBps: int64(mbit) * 1_000_000}
	return speed.Path{Name: name, Up: c, Down: c}
}

var (
	clean20  = path("clean 20 Mbit/s 80 ms", 20, 80*time.Millisecond)
	clean100 = path("clean 100 Mbit/s 20 ms", 100, 20*time.Millisecond)
)

var bridgeSeq atomic.Int64

func newBridge(t *testing.T, p speed.Path, seed uint64) (*speed.Bridge, *wire) {
	b, err := speed.StartBridge(fmt.Sprintf("e%d", bridgeSeq.Add(1)), p, seed)
	if err != nil {
		t.Fatal(err)
	}
	w := &wire{}
	b.SetFilter(w.filter)
	return b, w
}

// wire counts every IP packet the two ends put on the bridge (before the emulated link: a packet the link's queue
// later drops was still sent). Index 0 is up (client to server), 1 down.
type wire struct {
	packets, bytes [2]atomic.Uint64
	sizes          [2][1601]atomic.Uint64
}

func (w *wire) filter(pkt []byte, up bool, _ time.Time) (drop, reset bool) {
	d := 1
	if up {
		d = 0
	}
	w.packets[d].Add(1)
	w.bytes[d].Add(uint64(len(pkt)))
	w.sizes[d][min(len(pkt), 1600)].Add(1)
	return false, false
}

// Count is a snapshot of the wire counters.
type Count struct {
	UpPackets, UpBytes, DownPackets, DownBytes uint64
	sizes                                      [2][1601]uint64
}

func (w *wire) snap() Count {
	c := Count{UpPackets: w.packets[0].Load(), UpBytes: w.bytes[0].Load(), DownPackets: w.packets[1].Load(), DownBytes: w.bytes[1].Load()}
	for d := range 2 {
		for i := range c.sizes[d] {
			c.sizes[d][i] = w.sizes[d][i].Load()
		}
	}
	return c
}

func (c Count) since(b Count) Count {
	d := Count{UpPackets: c.UpPackets - b.UpPackets, UpBytes: c.UpBytes - b.UpBytes, DownPackets: c.DownPackets - b.DownPackets, DownBytes: c.DownBytes - b.DownBytes}
	for k := range 2 {
		for i := range d.sizes[k] {
			d.sizes[k][i] = c.sizes[k][i] - b.sizes[k][i]
		}
	}
	return d
}

// row is a running row with its daemons' process IDs and files.
type row struct {
	speed.Session
	Server, Client int
	// ServerLog and ClientLog are the daemons' output; Events the Rome lab client's event log.
	ServerLog, ClientLog, Events string
	Rome                         romelab.Files
}

// rows are this package's rows: romelab's standard rows and variants of them.
func rowNamed(binDir, name string) speed.Protocol {
	rome := func(r romelab.Rome) speed.Protocol {
		r.Bin, r.Label = binDir, name
		if r.RelayCC == "" {
			r.RelayCC, r.ClientBBR = "bbr1", true
		}
		return r
	}
	switch name {
	case "rome-bbr-egress-policy":
		return rome(romelab.Rome{EgressPolicy: true})
	case "rome-bbr-pad1":
		return rome(romelab.Rome{Padding: 1})
	case "rome-bbr-pad2":
		return rome(romelab.Rome{Padding: 2})
	case "rome-bbr-ping10s":
		return rome(romelab.Rome{ClientArgs: []string{"-ping", "10s", "-dead-after", "25s"}})
	case "rome-bbr-pad2-ping10s":
		return rome(romelab.Rome{Padding: 2, ClientArgs: []string{"-ping", "10s", "-dead-after", "25s"}})
	}
	return romelab.Rows(binDir, "")[name]
}

// startRow starts p on b, keeping its files under dir. more is appended to a Rome row's client arguments.
func startRow(b *speed.Bridge, p speed.Protocol, dir string, more ...string) (*row, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	r := &row{}
	var err error
	switch p := p.(type) {
	case romelab.Rome:
		p.LogDir = dir
		p.ClientArgs = append(append([]string{}, p.ClientArgs...), more...)
		p.Started = func(f romelab.Files) { r.Rome = f }
		if r.Session, err = p.Start(b); err != nil {
			return nil, err
		}
		r.Server, r.Client = r.Rome.RelayPID, r.Rome.ClientPID
		r.ServerLog, r.ClientLog, r.Events = r.Rome.RelayLog, r.Rome.ClientLog, r.Rome.Events
	case speedrows.Rival:
		p.LogDir = dir
		if r.Session, err = p.Start(b); err != nil {
			return nil, err
		}
		r.Server, r.Client = findPID(filepath.Join(dir, "hy-server.yaml")), findPID(filepath.Join(dir, "hy-client.yaml"))
		r.ServerLog, r.ClientLog = filepath.Join(dir, "server.log"), filepath.Join(dir, "client.log")
	default:
		return nil, fmt.Errorf("unknown row type %T", p)
	}
	if r.Server == 0 || r.Client == 0 {
		r.Stop()
		return nil, fmt.Errorf("process IDs not found (server %d, client %d)", r.Server, r.Client)
	}
	return r, nil
}

// findPID is the process whose command line contains text (a configuration file's path), or 0.
func findPID(text string) int {
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		cmdline, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if strings.Contains(string(cmdline), text) && !strings.Contains(string(cmdline), "ip\x00netns") {
			return pid
		}
	}
	return 0
}

// cpuSeconds is a process's user and system CPU time so far (all threads), from /proc/<pid>/stat at 100 ticks/s.
func cpuSeconds(pid int) (float64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	s := string(data)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(f) < 13 {
		return 0, fmt.Errorf("short stat")
	}
	u, _ := strconv.ParseFloat(f[11], 64)
	k, _ := strconv.ParseFloat(f[12], 64)
	return (u + k) / 100, nil
}

// peakRSS is VmHWM in MiB.
func peakRSS(pid int) float64 {
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			kb, _ := strconv.ParseFloat(strings.Fields(rest)[0], 64)
			return kb / 1024
		}
	}
	return math.NaN()
}

// stat is "mean [lo, hi] (min–max, n)" of values, with speed's Student's t interval.
func stat(values []float64, digits int) string {
	if len(values) == 0 {
		return "—"
	}
	s := speed.Summarize(values, 0, "", true)
	if len(values) == 1 {
		return fmt.Sprintf("%.*f (n=1)", digits, s.Mean)
	}
	return fmt.Sprintf("%.*f [%.*f, %.*f] (min %.*f, max %.*f, n=%d)", digits, s.Mean, digits, s.Lo, digits, s.Hi, digits, s.Min, digits, s.Max, s.N)
}

func readFile(p string) string {
	data, _ := os.ReadFile(p)
	return string(data)
}

func header(binDir string, names []string) string {
	var ps []speed.Protocol
	for _, n := range names {
		ps = append(ps, rowNamed(binDir, n))
	}
	return romelab.Header(binDir, ps, speed.Settings{Runs: 0, Sender: "cubic"})
}

// TestHeader writes the rows, the commit and the binaries' hashes for the results files.
func TestHeader(t *testing.T) {
	binDir := bin(t)
	text := header(binDir, []string{"rome-newreno", "rome-bbr", "rome-turbo", "rome-bbr-egress-policy", "rome-bbr-pad1", "rome-bbr-pad2",
		"rome-bbr-ping10s", "rome-bbr-pad2-ping10s", "hysteria2-bbr", "hysteria2-brutal"})
	if err := os.WriteFile(filepath.Join(outDir(t), "header.md"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
