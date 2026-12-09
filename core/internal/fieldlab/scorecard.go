//go:build fieldlab && advlab

package fieldlab

import (
	"encoding/json"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/seq"
	"math"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/netpath"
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
	N      int     `json:"n"`
	Mean   float64 `json:"mean"`
	SD     float64 `json:"sd"`
	Lo     float64 `json:"lo"`
	Hi     float64 `json:"hi"`
	Median float64 `json:"median"`
	Q1     float64 `json:"q1"`
	Q3     float64 `json:"q3"`
	// P10 and P90 are the 10th and 90th percentiles (addendum 2026-12-07).
	P10    float64   `json:"p10"`
	P90    float64   `json:"p90"`
	Values []float64 `json:"values"`
}

// SlowShare is the fraction of a summary's values below SlowFraction of its
// median: the slow runs a mean hides.
func (s Summary) SlowShare() float64 {
	if s.N == 0 {
		return 0
	}
	slow := 0
	for _, v := range s.Values {
		if v < SlowFraction*s.Median {
			slow++
		}
	}
	return float64(slow) / float64(s.N)
}

// SlowFraction is the share of the median below which a run counts as slow.
const SlowFraction = 0.7

// FastMbps is the goodput at or above which a run counts as fast: the fast
// mode of a bimodal row, which the slow share misses when most runs are slow
// (lead, 2026-12-07; the 20 Mbit/s paths).
const FastMbps = 15

// FastShare is the fraction of a summary's values at or above FastMbps.
func (s Summary) FastShare() float64 {
	if s.N == 0 {
		return 0
	}
	fast := 0
	for _, v := range s.Values {
		if v >= FastMbps {
			fast++
		}
	}
	return float64(fast) / float64(s.N)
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
	s.P10, s.P90 = quantile(sorted, 0.1), quantile(sorted, 0.9)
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
// that index, so rows pair by seed), its value, and how it is classified.
type Run struct {
	Index int     `json:"index"`
	Seed  uint64  `json:"seed"`
	Value float64 `json:"value"`
	// Harness is why the run failed for a reason outside the protocol (a
	// helper did not start or exited, setup failed, no data after the
	// warm-up): such a run is rerun and never compared. "" otherwise.
	Harness string `json:"harness,omitempty"`
	// Flag is the protocol behaviour the run showed that the outlier policy
	// names (a stall of MaxStall or more, under MinShareClean of the path
	// rate on a clean path): the run is kept at its measured value and
	// counted in the row's flagged share. "" otherwise.
	Flag string `json:"flag,omitempty"`
	// LongestGap is the longest time inside the span without a read (or,
	// for upload, without a receive), so Flag can be re-checked.
	LongestGap time.Duration `json:"longestGapNs"`
	// Intervals are the bytes per Interval of the span.
	Intervals []int64 `json:"intervals,omitempty"`
	// ResultSource is where an upload's result came from ("in-band" or
	// "out-of-band", Transfer.Source); empty for a download.
	ResultSource string `json:"resultSource,omitempty"`
	// Stats are the run's counters, read without perturbing it.
	Stats *RunStats `json:"stats,omitempty"`
	// Session is what the row's client reported about its session during the run (the matrix's Solomon rows: the
	// carrier, whether it used 0-RTT and the controllers the relay granted, one entry per change), so a controller
	// result can be told from a resume artefact. "" when the row reports nothing.
	Session string `json:"session,omitempty"`
}

// RunStats are a run's harness and path counters: what the path did (drops
// by reason, queue), how late the path delivered against its schedule, and
// the CPU time each helper used.
type RunStats struct {
	Up   emulate.Stats `json:"up"`
	Down emulate.Stats `json:"down"`
	// MaxLateness is the most a packet was delivered after its scheduled
	// time (the proxy's own lag).
	MaxLateness time.Duration `json:"maxLatenessNs"`
	ServerCPU   time.Duration `json:"serverCPUNs"`
	ClientCPU   time.Duration `json:"clientCPUNs"`
	// ServerTCP and ClientTCP are the inner TCP stacks' counters (gVisor, the
	// lab's stand-in for a device kernel); SenderRTOs is the bulk sender's
	// Timeouts (the server's for a download, the client's for an upload).
	ServerTCP  *TCPStats `json:"serverTCP,omitempty"`
	ClientTCP  *TCPStats `json:"clientTCP,omitempty"`
	SenderRTOs uint64    `json:"senderRTOs"`
	// SenderRetransmits is the bulk sender's inner Retransmits, and
	// SenderPathDrops what the path dropped in the sender's direction
	// (queue, random loss, blackout, blocking, policer, MTU): retransmits
	// beyond the path's drops were lost inside the tunnel ("in-tunnel loss").
	SenderRetransmits uint64 `json:"senderRetransmits"`
	SenderPathDrops   uint64 `json:"senderPathDrops"`
	// ClientCarrier is the Solomon client's carrier counters (capsules,
	// datagrams, Split pieces) and RelayCounters the relay's operator
	// counters; absent for rows without them.
	// Injected is what the path's attacker sent (Path.Inject).
	Injected      uint64            `json:"injected,omitempty"`
	ClientCarrier *netpath.Counters `json:"clientCarrier,omitempty"`
	// ClientUplinkCC is the Solomon client's upload controller at the end.
	ClientUplinkCC *ClientUplinkCC   `json:"clientUplinkCC,omitempty"`
	RelayCounters  map[string]uint64 `json:"relayCounters,omitempty"`
	// UpMTU and DownMTU are what the path MTU dropped and the largest
	// packet seen in each direction.
	UpMTU   MTUStats `json:"upMTU"`
	DownMTU MTUStats `json:"downMTU"`
}

// Kept reports whether the run is compared (it did not fail in the harness).
func (r Run) Kept() bool { return r.Harness == "" }

// Clean reports whether the run is kept and not flagged.
func (r Run) Clean() bool { return r.Harness == "" && r.Flag == "" }

// Row is one protocol in one mode in a cell.
type Row struct {
	Key      string `json:"key"`
	Protocol string `json:"protocol"`
	Mode     string `json:"mode"`
	Version  string `json:"version"`
	Config   string `json:"config"` // how it is configured, citing its documentation
	// Reference marks the row the others are compared with (Solomon's
	// headline row); at most one per cell.
	Reference bool `json:"reference,omitempty"`
	// Harness is the SHA-256 of the runner executable; Binary that of the
	// executable carrying the row's traffic (the same file for the rows the
	// runner carries itself, the pinned binary for a rival).
	Harness string `json:"harnessSHA256,omitempty"`
	Binary  string `json:"binarySHA256,omitempty"`
	// Note qualifies the row ("non-default", "MTU matched", ...).
	Note string `json:"note,omitempty"`
	Runs []Run  `json:"runs"`
	// Capped is set when the row stopped at the run cap still short of its
	// pairs: its comparisons are unstable.
	Capped bool `json:"capped,omitempty"`
	// Summary is over the kept runs (flagged ones at their measured value);
	// CleanSummary over the kept runs that are not flagged.
	Summary      Summary `json:"summary"`
	CleanSummary Summary `json:"cleanSummary"`
	// NotRun says why the row has no figures (blocked, not built yet).
	NotRun string `json:"notRun,omitempty"`
	// Sequential is the adaptive-n record of an own row judged by a copy bar (matrix -adaptive-pair): the design,
	// the look that stopped the cell, the bar's verdict there and the rival runs it used beyond the saved rows. The
	// copy bar reports this verdict instead of a fixed-n one.
	Sequential *Sequential `json:"sequential,omitempty"`
}

// Sequential is one cell's group-sequential decision (package seq).
type Sequential struct {
	Bar    seq.Bar   `json:"bar"`
	Looks  []int     `json:"looks"`
	Alphas []float64 `json:"alphas"` // one-sided, per look
	Margin float64   `json:"margin"`
	// N is the own row's kept runs at the deciding look; Verdict the bar's verdict there ("lead", "behind",
	// "not a lead", "not behind", "undecided at cap").
	N       int              `json:"n"`
	Verdict string           `json:"verdict"`
	Against []seq.Comparison `json:"against"`
	// TopUps are rival runs measured in the own row's job beyond the rival's saved runs, on the same seeds as the
	// own row's runs (indices past the saved ones).
	TopUps []TopUp `json:"topUps,omitempty"`
}

// TopUp is one rival's added runs.
type TopUp struct {
	Rival string `json:"rival"`
	Runs  []Run  `json:"runs"`
}

// Finish computes the row's summaries.
func (r *Row) Finish() {
	var all, clean []float64
	for _, run := range r.Runs {
		if run.Kept() {
			all = append(all, run.Value)
		}
		if run.Clean() {
			clean = append(clean, run.Value)
		}
	}
	r.Summary, r.CleanSummary = Summarize(all), Summarize(clean)
}

// DeadShare is the flagged share of a row's kept runs in a cell at which the
// row fails on that path (addendum 2026-12-06).
const DeadShare = 0.8

// FailsOnPath reports whether the row was flagged on at least DeadShare of
// its kept runs, with "k/N runs flagged: <first reason>". Such a row is
// reported as failing on the path and does not enter the paired analysis.
func (r *Row) FailsOnPath() (bool, string) {
	kept, flagged, first := 0, 0, ""
	for _, run := range r.Runs {
		if !run.Kept() {
			continue
		}
		kept++
		if run.Flag != "" {
			flagged++
			if first == "" {
				first = run.Flag
			}
		}
	}
	if kept == 0 || float64(flagged) < DeadShare*float64(kept) {
		return false, ""
	}
	return true, fmt.Sprintf("%d/%d runs flagged: %s", flagged, kept, first)
}

// InTunnelLoss reports whether the run's bulk sender retransmitted more inner
// segments than the path dropped in its direction (display only).
func (r Run) InTunnelLoss() bool {
	return r.Stats != nil && (r.Stats.ServerTCP != nil || r.Stats.ClientTCP != nil) &&
		r.Stats.SenderRetransmits > r.Stats.SenderPathDrops
}

// InTunnelLossShare is the share of the row's kept runs with counters that
// show in-tunnel loss; ok is false when no run has counters.
func (r *Row) InTunnelLossShare() (share float64, ok bool) {
	with, lost := 0, 0
	for _, run := range r.Runs {
		if !run.Kept() || run.Stats == nil || (run.Stats.ServerTCP == nil && run.Stats.ClientTCP == nil) {
			continue
		}
		with++
		if run.InTunnelLoss() {
			lost++
		}
	}
	if with == 0 {
		return 0, false
	}
	return float64(lost) / float64(with), true
}

// InnerRTOShare is the share of the row's kept runs, among those with inner
// TCP counters, whose bulk sender's inner TCP (gVisor, the lab's stand-in)
// had an RTO; ok is false when no run has counters (runs before 2026-12-07).
func (r *Row) InnerRTOShare() (share float64, ok bool) {
	with, rto := 0, 0
	for _, run := range r.Runs {
		if !run.Kept() || run.Stats == nil || (run.Stats.ServerTCP == nil && run.Stats.ClientTCP == nil) {
			continue
		}
		with++
		if run.Stats.SenderRTOs > 0 {
			rto++
		}
	}
	if with == 0 {
		return 0, false
	}
	return float64(rto) / float64(with), true
}

// Failed is the number of runs the harness failed.
func (r *Row) Failed() int { return len(r.Runs) - r.Summary.N }

// Flagged is the number of kept runs that are flagged.
func (r *Row) Flagged() int { return r.Summary.N - r.CleanSummary.N }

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
	// Comparisons are the reference row against each other row (Finish).
	Comparisons []Comparison `json:"comparisons,omitempty"`
}

// Finish computes every row's summaries and the reference row's comparison
// with each other row that ran.
func (c *Cell) Finish() {
	c.Comparisons = nil
	ref := -1
	for i := range c.Rows {
		c.Rows[i].Finish()
		if c.Rows[i].Reference && ref < 0 {
			ref = i
		}
	}
	if ref < 0 {
		return
	}
	for i := range c.Rows {
		if i != ref {
			c.Comparisons = append(c.Comparisons, Compare(*c, c.Rows[ref], c.Rows[i]))
		}
	}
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
	// Diagnostics lists the diagnostic settings in force (CUVEN_FIELDLAB_*
	// variables); a scorecard with any is not for publication.
	Diagnostics []string `json:"diagnostics,omitempty"`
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

// Analysis is one paired comparison over a set of seeds: the difference
// reference − other (other − reference when lower is better, so a positive
// difference always favours the reference).
type Analysis struct {
	Pairs int     `json:"pairs"`
	Diff  Summary `json:"diff"`
	// Relative is the mean difference as a fraction of the other row's mean
	// over the same pairs.
	Relative float64 `json:"relative"`
	// Verdict is "lead", "loss", "tie" or "n/a (reason)".
	Verdict string `json:"verdict"`
}

// Comparison is the reference row against another row, analysed twice: over
// the pairs where both runs are clean, and over all kept pairs (flagged runs
// at their measured value).
type Comparison struct {
	Reference string   `json:"reference"` // row keys
	Other     string   `json:"other"`
	CleanOnly Analysis `json:"cleanOnly"`
	All       Analysis `json:"all"`
	// Verdict is a lead or a loss only when both analyses agree; otherwise
	// "tie", "unstable (...)" or "n/a (...)".
	Verdict string `json:"verdict"`
	// FlaggedRef and FlaggedOther are each row's flagged share of its kept
	// runs.
	FlaggedRef   float64 `json:"flaggedRef"`
	FlaggedOther float64 `json:"flaggedOther"`
}

// Compare compares ref with other in cell c. Each analysis needs at least
// MinRuns pairs, a paired 95 % interval that excludes zero, and a relative
// difference of at least the cell's minimum effect; the comparison is a lead
// or a loss only when both analyses say so. Short of MinRuns pairs it is
// "unstable" when a row hit the run cap, "n/a" otherwise.
func Compare(c Cell, ref, other Row) Comparison {
	k := Comparison{Reference: ref.Key, Other: other.Key}
	if ref.NotRun != "" || other.NotRun != "" {
		k.Verdict = "n/a (not run)"
		return k
	}
	share := func(r Row) float64 {
		kept, flagged := 0, 0
		for _, run := range r.Runs {
			if run.Kept() {
				kept++
				if run.Flag != "" {
					flagged++
				}
			}
		}
		if kept == 0 {
			return 0
		}
		return float64(flagged) / float64(kept)
	}
	k.FlaggedRef, k.FlaggedOther = share(ref), share(other)
	refDead, refWhy := ref.FailsOnPath()
	otherDead, otherWhy := other.FailsOnPath()
	switch {
	case refDead && otherDead:
		k.Verdict = "both fail on this path"
		return k
	case otherDead:
		k.Verdict = "other row fails on this path (" + otherWhy + ")"
		return k
	case refDead:
		k.Verdict = "reference fails on this path (" + refWhy + ")"
		return k
	}
	k.CleanOnly = analyse(c, ref, other, Run.Clean)
	k.All = analyse(c, ref, other, Run.Kept)
	capped := ref.Capped || other.Capped
	switch {
	case k.All.Pairs < MinRuns && capped:
		k.Verdict = fmt.Sprintf("unstable (%d pairs < %d at the run cap)", k.All.Pairs, MinRuns)
	case k.CleanOnly.Pairs < MinRuns && capped:
		k.Verdict = fmt.Sprintf("unstable (%d clean pairs < %d at the run cap)", k.CleanOnly.Pairs, MinRuns)
	case k.All.Pairs < MinRuns || k.CleanOnly.Pairs < MinRuns:
		k.Verdict = fmt.Sprintf("n/a (%d pairs, %d clean, < %d)", k.All.Pairs, k.CleanOnly.Pairs, MinRuns)
	case k.CleanOnly.Verdict == k.All.Verdict:
		k.Verdict = k.All.Verdict
	default:
		k.Verdict = "tie"
	}
	return k
}

func analyse(c Cell, ref, other Row, use func(Run) bool) Analysis {
	values := map[uint64]float64{}
	for _, r := range other.Runs {
		if use(r) {
			values[r.Seed] = r.Value
		}
	}
	var diffs []float64
	var base float64
	for _, r := range ref.Runs {
		o, ok := values[r.Seed]
		if !use(r) || !ok {
			continue
		}
		d := r.Value - o
		if !c.HigherIsBetter {
			d = -d
		}
		diffs = append(diffs, d)
		base += o
	}
	a := Analysis{Pairs: len(diffs), Diff: Summarize(diffs)}
	if a.Pairs > 0 && base != 0 {
		a.Relative = a.Diff.Mean / math.Abs(base/float64(a.Pairs))
	}
	minEffect := c.MinEffect
	if minEffect == 0 {
		minEffect = DefaultMinEffect
	}
	switch {
	case a.Pairs < MinRuns:
		a.Verdict = fmt.Sprintf("n/a (%d pairs < %d)", a.Pairs, MinRuns)
	case a.Diff.Lo > 0 && a.Relative >= minEffect:
		a.Verdict = "lead"
	case a.Diff.Hi < 0 && -a.Relative >= minEffect:
		a.Verdict = "loss"
	default:
		a.Verdict = "tie"
	}
	return a
}

// PairsWith is the number of seeds at which both ref and other have a run
// that use accepts (Run.Kept or Run.Clean): the counts the run loop stops on.
func PairsWith(ref, other Row, use func(Run) bool) int {
	seeds := map[uint64]bool{}
	for _, r := range other.Runs {
		if use(r) {
			seeds[r.Seed] = true
		}
	}
	n := 0
	for _, r := range ref.Runs {
		if use(r) && seeds[r.Seed] {
			n++
		}
	}
	return n
}

// fewPairs reports whether ref and other have fewer than n kept or fewer than
// n clean pairs.
func fewPairs(ref, other Row, n int) bool {
	return PairsWith(ref, other, Run.Kept) < n || PairsWith(ref, other, Run.Clean) < n
}

// Measure runs row k of a cell once at run index i on the shared seed.
type Measure func(k, i int, seed uint64) Run

// RunCell runs the rows of c interleaved until every comparison has n kept
// pairs and n clean pairs, or maxRuns indices. At each index i (seed seed(i)) every row that
// still needs pairs runs once, in an order rotated by i; the reference row
// runs while any row still needs pairs with it. Without a reference row,
// each row runs until n kept runs. Rows still short at the cap are Capped.
// RunCell calls c.Finish.
func RunCell(c *Cell, n, maxRuns int, seed func(i int) uint64, measure Measure) {
	ref := -1
	for k := range c.Rows {
		if c.Rows[k].Reference && c.Rows[k].NotRun == "" {
			ref = k
			break
		}
	}
	short := func(k int) bool {
		r := &c.Rows[k]
		if r.NotRun != "" {
			return false
		}
		if ref < 0 {
			r.Finish()
			return r.Summary.N < n
		}
		if k == ref {
			others := 0
			for j := range c.Rows {
				if j != ref && c.Rows[j].NotRun == "" {
					others++
					if fewPairs(c.Rows[ref], c.Rows[j], n) {
						return true
					}
				}
			}
			if others > 0 {
				return false
			}
			// The reference alone still reaches n kept runs.
			r.Finish()
			return r.Summary.N < n
		}
		return fewPairs(c.Rows[ref], *r, n)
	}
	for i := range maxRuns {
		var todo []int
		for j := range c.Rows {
			if k := (j + i) % len(c.Rows); short(k) {
				todo = append(todo, k)
			}
		}
		if len(todo) == 0 {
			break
		}
		for _, k := range todo {
			run := measure(k, i, seed(i))
			run.Index, run.Seed = i, seed(i)
			c.Rows[k].Runs = append(c.Rows[k].Runs, run)
		}
	}
	for k := range c.Rows {
		c.Rows[k].Capped = short(k)
	}
	c.Finish()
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
// intervals, median and IQR, kept / flagged / failed runs, and the reference
// row's paired comparison with each other row (clean-only and all kept
// pairs); the label and provenance follow every table.
func (s *Scorecard) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n", s.Label)
	if len(s.Diagnostics) > 0 {
		fmt.Fprintf(&b, "**Diagnostic run, not for publication** (%s)\n\n", strings.Join(s.Diagnostics, ", "))
	}
	if s.Method != "" {
		fmt.Fprintf(&b, "%s\n\n", s.Method)
	}
	for _, c := range s.Cells {
		fmt.Fprintf(&b, "### %s — %s (%s)\n\nPath: %s (%s)", c.Name, c.Metric, c.Unit, c.Path, c.PathKind)
		if c.Note != "" {
			fmt.Fprintf(&b, " — %s", c.Note)
		}
		b.WriteString("\n\n| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | " +
			"Reference − this row, paired: clean pairs · all kept pairs | Verdict |\n|---|---|---|---|---|---|---|---|---|\n")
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
		cmps := map[string]Comparison{}
		for _, k := range c.Comparisons {
			cmps[k.Other] = k
		}
		var refRow Row
		for _, r := range c.Rows {
			if r.Reference {
				refRow = r
				break
			}
		}
		var notes []string
		for _, r := range rows {
			mode := r.Mode
			if r.Note != "" {
				mode += " (" + r.Note + ")"
			}
			if r.NotRun != "" {
				fmt.Fprintf(&b, "| %s | %s | %s | 0 / 0 / 0 | — | — | — | — | not run: %s |\n", r.Protocol, mode, r.Version, r.NotRun)
				continue
			}
			counts := fmt.Sprintf("%d / %d / %d", r.Summary.N, r.Flagged(), r.Failed())
			if r.Capped {
				counts += " — capped"
			}
			paired, verdict := "—", "reference"
			if !r.Reference {
				verdict = "—"
				if k, ok := cmps[r.Key]; ok {
					verdict = fmt.Sprintf("%s (flagged: ref %.0f %%, this %.0f %%)", k.Verdict, 100*k.FlaggedRef, 100*k.FlaggedOther)
					paired = analysisCell(k.CleanOnly) + " · " + analysisCell(k.All)
					refDead, _ := refRow.FailsOnPath()
					otherDead, _ := r.FailsOnPath()
					switch {
					case refDead && otherDead:
						paired = "—"
					case otherDead:
						paired = absoluteCell(refRow)
					case refDead:
						paired = absoluteCell(r)
					}
				}
			}
			if dead, why := r.FailsOnPath(); dead {
				verdict = "「此路径上无法工作」 fails on this path (" + why + "); " + verdict
			}
			if r.Summary.N == 0 {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | — | — | — | — | n/a (no kept runs) |\n", r.Protocol, mode, r.Version, counts)
			} else {
				rto := ""
				if share, ok := r.InnerRTOShare(); ok {
					rto = fmt.Sprintf(", %.0f %% inner RTO", 100*share)
				}
				if share, ok := r.InTunnelLossShare(); ok {
					rto += fmt.Sprintf(", %.0f %% in-tunnel loss", 100*share)
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %.2f | %.2f – %.2f | %.2f (%.2f – %.2f; %.2f – %.2f); %.0f %% < %.0f %% of median, %.0f %% ≥ %d Mbit/s%s | %s | %s |\n",
					r.Protocol, mode, r.Version, counts, r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, r.Summary.Median, r.Summary.Q1,
					r.Summary.Q3, r.Summary.P10, r.Summary.P90, 100*r.Summary.SlowShare(), 100*SlowFraction,
					100*r.Summary.FastShare(), FastMbps, rto, paired, verdict)
			}
			for _, run := range r.Runs {
				switch {
				case run.Harness != "":
					notes = append(notes, fmt.Sprintf("- %s, %s, run %d (seed %d): failed, not compared: %s", r.Protocol, r.Mode, run.Index, run.Seed, run.Harness))
				case run.Flag != "":
					notes = append(notes, fmt.Sprintf("- %s, %s, run %d (seed %d): flagged, kept at %.2f: %s", r.Protocol, r.Mode, run.Index, run.Seed, run.Value, run.Flag))
				}
				if run.Kept() && run.Stats != nil && run.Stats.SenderRTOs > 0 {
					notes = append(notes, fmt.Sprintf("- %s, %s, run %d (seed %d): inner RTO (lab stand-in), kept at %.2f: the bulk sender's gVisor TCP had %d RTO(s)",
						r.Protocol, r.Mode, run.Index, run.Seed, run.Value, run.Stats.SenderRTOs))
				}
				if run.Kept() && run.InTunnelLoss() {
					notes = append(notes, fmt.Sprintf("- %s, %s, run %d (seed %d): in-tunnel loss, kept at %.2f: the bulk sender retransmitted %d inner segments, the path dropped %d",
						r.Protocol, r.Mode, run.Index, run.Seed, run.Value, run.Stats.SenderRetransmits, run.Stats.SenderPathDrops))
				}
			}
		}
		b.WriteString("\n")
		if len(notes) > 0 {
			b.WriteString("Failed, flagged, inner-RTO and in-tunnel-loss runs:\n\n" + strings.Join(notes, "\n") + "\n\n")
		}
		fmt.Fprintf(&b, "%s\n\n", s.provenance(c))
	}
	return b.String()
}

func analysisCell(a Analysis) string {
	if a.Pairs == 0 {
		return "no pairs"
	}
	rel := fmt.Sprintf("%+.1f %%", 100*a.Relative)
	if a.Relative == 0 && a.Diff.Mean != 0 {
		rel = "relative n/a (zero base)" // analyse leaves Relative 0 only for a zero base
	}
	return fmt.Sprintf("%+.2f (%+.2f – %+.2f), %s, %d pairs", a.Diff.Mean, a.Diff.Lo, a.Diff.Hi, rel, a.Pairs)
}

// absoluteCell is a row's own goodput, for a comparison with a row that fails
// on the path.
func absoluteCell(r Row) string {
	if r.Summary.N == 0 {
		return "no kept runs"
	}
	return fmt.Sprintf("working row alone: %.2f (%.2f – %.2f), n = %d", r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, r.Summary.N)
}
