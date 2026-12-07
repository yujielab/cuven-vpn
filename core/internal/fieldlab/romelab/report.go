//go:build fieldlab && advlab && linux

package romelab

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
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// SettingsFromEnv mirrors speedrows: CUVEN_FIELDLAB_RUNS (10), CUVEN_FIELDLAB_SECONDS (30), CUVEN_FIELDLAB_SENDERS
// (cubic).
func SettingsFromEnv() []Settings {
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

// KeepPaths keeps the paths whose name contains a part of CUVEN_FIELDLAB_PATHS (comma-separated; empty: all).
func KeepPaths(paths []speed.Path) []speed.Path {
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

// Header describes a table's machine, rows, commit and binaries.
func Header(bin string, protocols []speed.Protocol, set Settings) string {
	var b strings.Builder
	host, _ := os.Hostname()
	fmt.Fprintf(&b, "Machine: %s, %d CPUs. Inner TCP sender: **%s**. n = %d, each run a fresh bridge, origin and session; "+
		"a run whose bridge overflowed or lagged (p99 > %v) is void.\n\nRows:\n\n", host, NumCPU(), set.Sender, set.Runs, speed.MaxLagP99)
	for _, p := range protocols {
		fmt.Fprintf(&b, "- **%s**: %s\n", p.Name(), p.Config())
	}
	b.WriteString("\nCommit " + Commit() + ". Executed binaries (SHA-256):\n\n")
	for _, l := range configs.HashLines(Hashes(bin)) {
		b.WriteString("- " + l + "\n")
	}
	return b.String() + "\n"
}

// Hashes are every executed binary's SHA-256: the pinned rivals, the Rome binaries and this test binary.
func Hashes(bin string) map[string]string {
	h := map[string]string{}
	for name := range configs.Pinned {
		if _, err := os.Stat(bin + "/" + name); err == nil {
			h[name] = fileHash(bin + "/" + name)
		}
	}
	self, _ := os.Executable()
	h["romelab.test (origin and driver roles)"] = fileHash(self)
	for _, name := range []string{"cuven-rome-relay", "cuven-rome-labclient"} {
		h[name] = fileHash(bin + "/" + name)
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

// Commit is the checkout's commit, with +dirty when tracked files differ.
func Commit() string {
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

func NumCPU() int {
	data, _ := os.ReadFile("/proc/cpuinfo")
	return strings.Count(string(data), "processor\t:")
}

// Record is one table of a run, as written beside the Markdown (ROMELAB_OUT + ".json").
type Record struct {
	Table    string            `json:"table"`
	Commit   string            `json:"commit"`
	Settings Settings          `json:"settings"`
	Seeds    string            `json:"seeds"`
	Binaries map[string]string `json:"binaries"`
	Cells    []CellJSON        `json:"cells"`
}

// CellJSON is a Cell with its summary's NaN and ±Inf as null.
type CellJSON struct {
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

func ToJSON(c Cell) CellJSON {
	s := c.Summary
	return CellJSON{Protocol: c.Protocol, Path: c.Path, N: s.N, Failed: s.Failed, Unit: s.Unit,
		Mean: finite(s.Mean), Lo: finite(s.Lo), Hi: finite(s.Hi), P50: finite(s.P50), P95: finite(s.P95),
		Min: finite(s.Min), Max: finite(s.Max), Errs: c.Errs, Void: c.Void, LagP99Micros: c.LagP99.Microseconds(), Note: c.Note}
}

// Recorder collects a run's tables and rewrites ROMELAB_OUT (Markdown) and ROMELAB_OUT.json after each.
type Recorder struct {
	bin     string
	text    strings.Builder
	records []Record
}

// NewRecorder returns a recorder for the lab's bin directory; its text starts with header.
func NewRecorder(bin, header string) *Recorder {
	r := &Recorder{bin: bin}
	r.text.WriteString(header)
	return r
}

// Text is the Markdown so far.
func (r *Recorder) Text() string { return r.text.String() }

// Note appends Markdown (a paragraph, a table of another kind) and rewrites the files.
func (r *Recorder) Note(markdown string) error {
	r.text.WriteString(markdown + "\n")
	return r.Write()
}

// Add records one table: its cells go to the JSON, its Markdown to the text.
func (r *Recorder) Add(title, table string, set Settings, seedBase int, cells map[[2]string]Cell) error {
	rec := Record{Table: title, Commit: Commit(), Settings: set, Binaries: Hashes(r.bin),
		Seeds: fmt.Sprintf("%d..%d", seedBase, seedBase+set.Runs-1)}
	keys := make([][2]string, 0, len(cells))
	for k := range cells {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return strings.Compare(a[1]+"\x00"+a[0], b[1]+"\x00"+b[0]) })
	for _, k := range keys {
		rec.Cells = append(rec.Cells, ToJSON(cells[k]))
	}
	r.records = append(r.records, rec)
	r.text.WriteString(table + "\n")
	return r.Write()
}

// Write rewrites ROMELAB_OUT and ROMELAB_OUT.json (nothing without ROMELAB_OUT).
func (r *Recorder) Write() error {
	file := os.Getenv("ROMELAB_OUT")
	if file == "" {
		return nil
	}
	if err := os.WriteFile(file, []byte(r.text.String()), 0o644); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r.records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file+".json", append(data, '\n'), 0o644)
}
