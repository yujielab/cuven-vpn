//go:build fieldlab && advlab

package fieldlab

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Label goes on every figure fieldlab produces (DESIGN18 §0).
const Label = "我们的实验室测量"

// MinRuns is the fewest valid paired runs a comparison needs before it may
// be called a lead or a loss.
const MinRuns = 10

// DefaultMinEffect is the smallest relative difference a lead or a loss must
// show (as a fraction of the other row's mean), besides a paired interval
// that excludes zero.
const DefaultMinEffect = 0.05

// Summary is a row's valid runs: mean with a 95 % interval (Student's t),
// median and interquartile range.
type Summary struct {
	N      int       `json:"n"`
	Mean   float64   `json:"mean"`
	SD     float64   `json:"sd"`
	Lo     float64   `json:"lo"`
	Hi     float64   `json:"hi"`
	Median float64   `json:"median"`
	Q1     float64   `json:"q1"`
	Q3     float64   `json:"q3"`
	Values []float64 `json:"values"`
}

// t975 holds the 0.975 quantile of Student's t for 1..30 degrees of freedom.
var t975 = [...]float64{12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160,
	2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042}

func tQuantile(df int) float64 {
	if df >= 1 && df <= len(t975) {
		return t975[df-1]
	}
	return 1.96
}

// Summarize returns the mean, sample SD, 95 % t interval, median and
// quartiles of values.
func Summarize(values []float64) Summary {
	s := Summary{N: len(values), Values: append([]float64(nil), values...)}
	if s.N == 0 {
		return s
	}
	for _, v := range values {
		s.Mean += v
	}
	s.Mean /= float64(s.N)
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	s.Median, s.Q1, s.Q3 = quantile(sorted, 0.5), quantile(sorted, 0.25), quantile(sorted, 0.75)
	if s.N < 2 {
		s.Lo, s.Hi = s.Mean, s.Mean
		return s
	}
	for _, v := range values {
		s.SD += (v - s.Mean) * (v - s.Mean)
	}
	s.SD = math.Sqrt(s.SD / float64(s.N-1))
	half := tQuantile(s.N-1) * s.SD / math.Sqrt(float64(s.N))
	s.Lo, s.Hi = s.Mean-half, s.Mean+half
	return s
}

// quantile interpolates linearly between the order statistics of sorted
// (type 7, the common default).
func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	h := q * float64(len(sorted)-1)
	lo := int(math.Floor(h))
	if lo+1 >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	return sorted[lo] + (h-float64(lo))*(sorted[lo+1]-sorted[lo])
}

// Run is one run of a row: its index and seed (the same for every row at
// that index, so rows pair by seed), its value, and whether it is valid.
type Run struct {
	Index int     `json:"index"`
	Seed  uint64  `json:"seed"`
	Value float64 `json:"value"`
	// Invalid is why the run does not count ("" when it counts): it failed,
	// or Validity rejected it. Invalid runs are published, never averaged.
	Invalid string `json:"invalid,omitempty"`
}

// Row is one protocol in one mode in a cell.
type Row struct {
	Protocol string `json:"protocol"`
	Mode     string `json:"mode"`
	Version  string `json:"version"`
	Config   string `json:"config"` // how it is configured, citing its documentation
	// Reference marks the row the others are compared with (Solomon's
	// headline row); at most one per cell.
	Reference bool `json:"reference,omitempty"`
	// Binary is the SHA-256 of the executable that ran the row.
	Binary string `json:"binarySHA256,omitempty"`
	// Note qualifies the row ("non-default", "MTU matched", ...).
	Note string `json:"note,omitempty"`
	Runs []Run  `json:"runs"`
	// Target is how many valid runs the row was to reach; a row that hit the
	// run cap first is unstable.
	Target  int     `json:"target"`
	Summary Summary `json:"summary"` // valid runs only
	// NotRun says why the row has no figures (blocked, not built yet).
	NotRun string `json:"notRun,omitempty"`
}

// Finish computes the row's summary from its valid runs.
func (r *Row) Finish() {
	var v []float64
	for _, run := range r.Runs {
		if run.Invalid == "" {
			v = append(v, run.Value)
		}
	}
	r.Summary = Summarize(v)
}

// Failed is the number of invalid runs.
func (r *Row) Failed() int { return len(r.Runs) - r.Summary.N }

// Unstable reports whether the row stopped short of its target.
func (r *Row) Unstable() bool { return r.NotRun == "" && r.Target > 0 && r.Summary.N < r.Target }

// Cell is one metric on one path.
type Cell struct {
	Name   string `json:"name"`
	Metric string `json:"metric"`
	Unit   string `json:"unit"`
	// HigherIsBetter orders the rows.
	HigherIsBetter bool   `json:"higherIsBetter"`
	Path           string `json:"path"`
	// PathKind is how the path is made ("loopback UDP proxy, gVisor inner TCP").
	PathKind string `json:"pathKind"`
	// MinEffect is the smallest relative difference called a lead or loss
	// (DefaultMinEffect when zero).
	MinEffect float64 `json:"minEffect,omitempty"`
	// Note qualifies the whole cell ("inner-TCP-limited").
	Note string `json:"note,omitempty"`
	Rows []Row  `json:"rows"`
}

// Machine identifies where a scorecard was measured.
type Machine struct {
	CPUs       int    `json:"cpus"`
	GOMAXPROCS int    `json:"gomaxprocs"`
	CPUModel   string `json:"cpuModel"`
	Kernel     string `json:"kernel"`
	GoVersion  string `json:"go"`
	OS         string `json:"os"`
	// LoadStart and LoadEnd are the 1-minute load averages at the start and
	// the end of the run.
	LoadStart float64 `json:"loadStart"`
	LoadEnd   float64 `json:"loadEnd"`
	// TCP holds the host's net.ipv4.tcp_* settings that shape kernel TCP
	// (congestion control, buffers, SACK, timestamps).
	TCP map[string]string `json:"tcp,omitempty"`
}

// Scorecard is a run's cells with its provenance.
type Scorecard struct {
	Label   string    `json:"label"`
	Commit  string    `json:"commit"`
	When    time.Time `json:"when"`
	Machine Machine   `json:"machine"`
	Cells   []Cell    `json:"cells"`
	Method  string    `json:"method"`
}

// ThisMachine describes the running machine; LoadEnd is left for EndLoad.
func ThisMachine() Machine {
	m := Machine{CPUs: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), GoVersion: runtime.Version(),
		OS: runtime.GOOS + "/" + runtime.GOARCH, Kernel: readTrim("/proc/sys/kernel/osrelease"), LoadStart: loadAverage()}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "model name" {
				m.CPUModel = strings.TrimSpace(v)
				break
			}
		}
	}
	for _, k := range []string{"tcp_congestion_control", "tcp_rmem", "tcp_wmem", "tcp_sack", "tcp_timestamps",
		"tcp_window_scaling", "tcp_ecn", "tcp_no_metrics_save", "tcp_slow_start_after_idle"} {
		if v := readTrim("/proc/sys/net/ipv4/" + k); v != "" {
			if m.TCP == nil {
				m.TCP = map[string]string{}
			}
			m.TCP[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	return m
}

// EndLoad records the load average at the end of the run.
func (m *Machine) EndLoad() { m.LoadEnd = loadAverage() }

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func loadAverage() float64 {
	f := strings.Fields(readTrim("/proc/loadavg"))
	if len(f) == 0 {
		return -1
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return -1
	}
	return v
}

// Comparison is the reference row against another row, paired by seed over
// the runs valid in both: the difference reference − other (or other −
// reference when lower is better, so a positive difference always favours
// the reference).
type Comparison struct {
	Pairs int     `json:"pairs"`
	Diff  Summary `json:"diff"`
	// Relative is the mean difference as a fraction of the other row's mean
	// over the same pairs.
	Relative float64 `json:"relative"`
	// Verdict is "lead", "loss", "tie" or "n/a" (with the reason).
	Verdict string `json:"verdict"`
}

// Compare compares ref with other in cell c: a lead (or a loss) needs at
// least MinRuns pairs, a paired 95 % interval that excludes zero, and a
// relative difference of at least the cell's minimum effect. Rows that did
// not run or are unstable are n/a.
func Compare(c Cell, ref, other Row) Comparison {
	switch {
	case ref.NotRun != "" || other.NotRun != "":
		return Comparison{Verdict: "n/a (not run)"}
	case ref.Unstable() || other.Unstable():
		return Comparison{Verdict: "n/a (unstable)"}
	}
	valid := map[uint64]float64{}
	for _, r := range other.Runs {
		if r.Invalid == "" {
			valid[r.Seed] = r.Value
		}
	}
	var diffs []float64
	var base float64
	for _, r := range ref.Runs {
		o, ok := valid[r.Seed]
		if r.Invalid != "" || !ok {
			continue
		}
		d := r.Value - o
		if !c.HigherIsBetter {
			d = -d
		}
		diffs = append(diffs, d)
		base += o
	}
	cmp := Comparison{Pairs: len(diffs), Diff: Summarize(diffs)}
	if cmp.Pairs > 0 && base != 0 {
		cmp.Relative = cmp.Diff.Mean / math.Abs(base/float64(cmp.Pairs))
	}
	minEffect := c.MinEffect
	if minEffect == 0 {
		minEffect = DefaultMinEffect
	}
	switch {
	case cmp.Pairs < MinRuns:
		cmp.Verdict = fmt.Sprintf("n/a (%d pairs < %d)", cmp.Pairs, MinRuns)
	case cmp.Diff.Lo > 0 && cmp.Relative >= minEffect:
		cmp.Verdict = "lead"
	case cmp.Diff.Hi < 0 && -cmp.Relative >= minEffect:
		cmp.Verdict = "loss"
	default:
		cmp.Verdict = "tie"
	}
	return cmp
}

// WriteJSON writes the scorecard.
func (s *Scorecard) WriteJSON(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// provenance is the line repeated under every table.
func (s *Scorecard) provenance(c Cell) string {
	m := s.Machine
	return fmt.Sprintf("「%s」 · commit `%s` · %s · %s · %s, kernel %s, %d CPUs (GOMAXPROCS %d), %s, %s · load %.2f → %.2f",
		s.Label, s.Commit, s.When.UTC().Format("2006-01-02 15:04 UTC"), c.PathKind, orUnknown(m.CPUModel), orUnknown(m.Kernel),
		m.CPUs, m.GOMAXPROCS, m.GoVersion, m.OS, m.LoadStart, m.LoadEnd)
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// Markdown renders the scorecard: per cell, the rows by mean with 95 %
// intervals, median and IQR, valid and failed runs, and the reference row's
// paired comparison with each other row; the label and provenance follow
// every table.
func (s *Scorecard) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n", s.Label)
	if s.Method != "" {
		fmt.Fprintf(&b, "%s\n\n", s.Method)
	}
	for _, c := range s.Cells {
		fmt.Fprintf(&b, "### %s — %s (%s)\n\nPath: %s (%s)", c.Name, c.Metric, c.Unit, c.Path, c.PathKind)
		if c.Note != "" {
			fmt.Fprintf(&b, " — %s", c.Note)
		}
		b.WriteString("\n\n| Protocol | Mode | Version | valid / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired (95 %) | Verdict |\n|---|---|---|---|---|---|---|---|---|\n")
		rows := append([]Row(nil), c.Rows...)
		sort.SliceStable(rows, func(i, j int) bool {
			ri, rj := rows[i].NotRun == "" && rows[i].Summary.N > 0, rows[j].NotRun == "" && rows[j].Summary.N > 0
			if ri != rj {
				return ri
			}
			if c.HigherIsBetter {
				return rows[i].Summary.Mean > rows[j].Summary.Mean
			}
			return rows[i].Summary.Mean < rows[j].Summary.Mean
		})
		var ref *Row
		for i := range c.Rows {
			if c.Rows[i].Reference {
				ref = &c.Rows[i]
				break
			}
		}
		var failures []string
		for _, r := range rows {
			mode := r.Mode
			if r.Note != "" {
				mode += " (" + r.Note + ")"
			}
			if r.NotRun != "" {
				fmt.Fprintf(&b, "| %s | %s | %s | 0 / 0 | — | — | — | — | not run: %s |\n", r.Protocol, mode, r.Version, r.NotRun)
				continue
			}
			counts := fmt.Sprintf("%d / %d", r.Summary.N, r.Failed())
			if r.Unstable() {
				counts += fmt.Sprintf(" — unstable (%d/%d failed)", r.Failed(), len(r.Runs))
			}
			cmp, verdict := "—", "reference"
			if !r.Reference {
				verdict = "—"
				if ref != nil {
					k := Compare(c, *ref, r)
					verdict = k.Verdict
					if k.Pairs > 0 {
						cmp = fmt.Sprintf("%+.2f (%+.2f – %+.2f), %+.1f %%, %d pairs", k.Diff.Mean, k.Diff.Lo, k.Diff.Hi, 100*k.Relative, k.Pairs)
					}
				}
			}
			if r.Summary.N == 0 {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | — | — | — | — | n/a (no valid runs) |\n", r.Protocol, mode, r.Version, counts)
			} else {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %.2f | %.2f – %.2f | %.2f (%.2f – %.2f) | %s | %s |\n", r.Protocol, mode, r.Version,
					counts, r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, r.Summary.Median, r.Summary.Q1, r.Summary.Q3, cmp, verdict)
			}
			for _, run := range r.Runs {
				if run.Invalid != "" {
					failures = append(failures, fmt.Sprintf("- %s, %s, run %d (seed %d): %s", r.Protocol, r.Mode, run.Index, run.Seed, run.Invalid))
				}
			}
		}
		b.WriteString("\n")
		if len(failures) > 0 {
			b.WriteString("Invalid runs (published, not averaged):\n\n" + strings.Join(failures, "\n") + "\n\n")
		}
		fmt.Fprintf(&b, "%s\n\n", s.provenance(c))
	}
	return b.String()
}
