//go:build fieldlab && advlab && linux

// Package handover runs the mobile handover cell (R18 robustness): every contender on a client with two paths
// (speed.ClientPaths), through a break-before-make or a make-before-break change of path in the middle of a
// transfer. Each run is one JSON line in OUT/runs.jsonl with its raw samples, so every figure can be recomputed;
// Summarize renders the table.
package handover

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/matrix"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

const mbit = 1_000_000

// The two paths: Wi-Fi first (50 Mbit/s, 30 ms RTT), cellular second (20 Mbit/s, 80 ms RTT, the matrix's base line).
var (
	First  = symmetric("Wi-Fi: 50 Mbit/s, 30 ms RTT", 30*time.Millisecond, 50*mbit)
	Second = symmetric("cellular: 20 Mbit/s, 80 ms RTT", 80*time.Millisecond, 20*mbit)
)

func symmetric(name string, rtt time.Duration, rate int64) speed.Path {
	c := emulate.Config{Delay: rtt / 2, RateBps: rate}
	return speed.Path{Name: name, Up: c, Down: c}
}

// Scenario is one handover: when, after T0, the first path degrades, the system moves its route and the first path
// dies. Notify is when the client is told (NetworkChanged for Solomon; the WireGuard app's socket bump).
type Scenario struct {
	Key, Name string
	// DegradeLoss and DegradeRate are the first path's loss and rate limit (bits per second) from T0 (0: none).
	DegradeLoss float64
	DegradeRate int64
	// Move and Kill are the offsets from T0 of the route move (with the notification) and of the first path's end.
	Move, Kill time.Duration
	// The control scenarios, which have no handover: Steady is a loss the first path has from the start (no event
	// at T0); Restore, when set, ends the degradation that long after T0, with no route move and no kill; Span,
	// when set, replaces Window for the scenario's figures; Measures, when set, limits the scenario's measures.
	Steady   float64
	Restore  time.Duration
	Span     time.Duration
	Measures []string
}

// window is the span after T0 the scenario's figures cover.
func (sc Scenario) window() time.Duration {
	if sc.Span > 0 {
		return sc.Span
	}
	return Window
}

// first is the scenario's first path.
func (sc Scenario) first() speed.Path {
	p := First
	if sc.Steady > 0 {
		p.Name += fmt.Sprintf(", %g %% loss", sc.Steady*100)
		p.Up.Loss, p.Down.Loss = sc.Steady, sc.Steady
	}
	return p
}

// handover is whether the scenario ends the first path.
func (sc Scenario) handover() bool { return sc.Steady == 0 && sc.Restore == 0 }

// Scenarios are the cell's two handovers.
var Scenarios = []Scenario{
	{Key: "bbm", Name: "break-before-make: the Wi-Fi path dies at T0 and the system moves to cellular at once"},
	{Key: "mbb", Name: "make-before-break: from T0 Wi-Fi is policed to 2 Mbit/s and loses 30 % of what passes; the system moves to cellular at T0+3 s; Wi-Fi dies at T0+5 s",
		DegradeLoss: 0.30, DegradeRate: 2 * mbit, Move: 3 * time.Second, Kill: 5 * time.Second},
	// Controls for a trigger that moves the tunnel before the OS does: paths it must stay on, and one it may leave
	// and must come back to. They run only when named (-scenarios).
	{Key: "steady1", Name: "control, no handover: Wi-Fi with 1 % random loss throughout", Steady: 0.01, Measures: []string{"down"}},
	{Key: "steady3", Name: "control, no handover: Wi-Fi with 3 % random loss throughout", Steady: 0.03, Measures: []string{"down"}},
	{Key: "steady10", Name: "control, no handover: Wi-Fi with 10 % random loss throughout", Steady: 0.10, Measures: []string{"down"}},
	{Key: "dip", Name: "control, no handover: from T0 Wi-Fi is policed to 2 Mbit/s and loses 30 % for 4 s, then is whole again; the system never moves",
		DegradeLoss: 0.30, DegradeRate: 2 * mbit, Restore: 4 * time.Second, Span: 45 * time.Second, Measures: []string{"down"}},
}

// controls are the scenarios that run only when named.
func (sc Scenario) control() bool { return !sc.handover() }

// Window is the span after T0 the figures cover.
const Window = 10 * time.Second

// Record is one run.
type Record struct {
	Row, Scenario, Measure string
	Index                  int
	Seed                   uint64
	// Harness is why the run does not count (rerun); Err what the row failed at (kept, at the penalty).
	Harness string `json:",omitempty"`
	Err     string `json:",omitempty"`
	// T0, Moved, Notified and Killed are the events' times (Unix ns); Begin and BucketNs the samples' frame.
	T0, Moved, Notified, Killed int64
	Begin, BucketNs             int64
	Samples                     []int64 `json:",omitempty"`
	DiedAt                      int64   `json:",omitempty"`
	// Values are the run's figures (Figures computes them from the samples).
	Values map[string]float64
	// Client is the Solomon client's counters at the end of the run (speed.HandoverClientStats), when the row has
	// them.
	Client *speed.HandoverClientStats `json:",omitempty"`
	// SecondBytesAtT0 and SecondPacketsAtT0 are what had crossed with the second path's address when the events
	// began ([up, down]): a standby path's cost; SecondBytesEnd the same at the end of the run.
	SecondBytesAtT0, SecondPacketsAtT0, SecondBytesEnd [2]uint64
	Version                                            string `json:",omitempty"`
}

// Options is one run of the cell.
type Options struct {
	Bin, Out, Relay string
	Solomon         string
	Rivals          []string
	Scenarios       []string
	Measures        []string
	N, MaxRuns      int
	Sender          string
	StopAfter       time.Duration
	Log             func(format string, args ...any)
}

// row is a contender with its notification.
type row struct {
	name string
	p    speed.Protocol
	// bump makes the WireGuard row do what the WireGuard iOS app does on a path update: re-bind and send a
	// keepalive at once (wireguard-apple's bumpSockets), here by toggling the persistent keepalive.
	bump bool
}

// Rows builds the contenders: the Solomon rows (matrix.ParseSolomon's format), the rivals, and "wireguard+bump".
func Rows(o Options) ([]row, []string, error) {
	rivals := slices.DeleteFunc(slices.Clone(o.Rivals), func(s string) bool { return s == "wireguard+bump" })
	ps, missing, err := matrix.Contenders(matrix.Options{Bin: o.Bin, Solomon: o.Solomon, Rivals: rivals, Relay: o.Relay})
	if err != nil {
		return nil, nil, err
	}
	var rows []row
	for _, p := range ps {
		rows = append(rows, row{name: p.Name(), p: p})
	}
	if slices.Contains(o.Rivals, "wireguard+bump") && speedrows.Available(configs.WireGuard, o.Bin) == nil {
		rows = append(rows, row{name: "wireguard+bump", bump: true, p: speedrows.Rival{Protocol: configs.WireGuard, Bin: o.Bin}})
	}
	return rows, missing, nil
}

type harnessError struct{ error }

func harness(err error) error { return harnessError{err} }

var seq int

// runOne runs one handover of r.
func runOne(r row, sc Scenario, measure string, index int, sender string) (rec Record) {
	seed := uint64(0x5eed0000 + index)
	rec = Record{Row: r.name, Scenario: sc.Key, Measure: measure, Index: index, Seed: seed, Values: map[string]float64{}}
	if v, ok := r.p.(speed.Versioner); ok {
		rec.Version = v.Version()
	}
	err := func() error {
		seq++
		b, err := speed.StartBridge(fmt.Sprintf("h%d", seq%10000), sc.first(), seed)
		if err != nil {
			return harness(err)
		}
		defer b.Close()
		paths, err := b.AddClientPath(Second, seed)
		if err != nil {
			return harness(err)
		}
		if _, err := b.SetDefaultSender(sender); err != nil {
			return harness(err)
		}
		stop, err := speed.StartOrigin(b, sender)
		if err != nil {
			return harness(err)
		}
		defer stop()
		p, ctl := r.p, ""
		if sol, ok := p.(speed.Solomon); ok && sol.Mode != nil {
			dir, err := os.MkdirTemp("", "handover-ctl-")
			if err != nil {
				return harness(err)
			}
			defer os.RemoveAll(dir)
			ctl = filepath.Join(dir, "ctl")
			m := *sol.Mode
			// The app reports the first path before the start: Wi-Fi (type 1), IPv4 (flag 4).
			m.Env = append(slices.Clone(m.Env), speed.HandoverControlEnv+"="+ctl,
				fmt.Sprintf("%s=%s,%d,1,4", speed.HandoverPathEnv, paths.FirstDev, paths.FirstIndex))
			sol.Mode = &m
			p = sol
		}
		s, err := p.Start(b)
		if err != nil {
			var ce speed.ConnectError
			if errors.As(err, &ce) {
				return fmt.Errorf("start: %w", err)
			}
			return harness(fmt.Errorf("start %s: %w", r.name, err))
		}
		defer s.Stop()
		if err := speed.CheckVia(b, s); err != nil {
			return harness(err)
		}
		if ctl != "" {
			// The OS reports cellular as available beside Wi-Fi the whole time; only the warm standby prototype
			// (speed.HandoverWarmEnv in the row's env) uses it.
			if err := speed.HandoverSend(ctl, fmt.Sprintf("standby %s %d 2 5", paths.SecondDev, paths.SecondIndex)); err != nil {
				return harness(err)
			}
		}
		notify := func() {
			switch {
			case ctl != "":
				// Cellular (type 2), expensive and IPv4 (flags 1|4).
				_ = speed.HandoverSend(ctl, fmt.Sprintf("net %s %d 2 5", paths.SecondDev, paths.SecondIndex))
			case r.bump:
				bumpWireGuard(b)
			}
		}
		var job speed.Job
		lead := 6 * time.Second // the transfer's warm-up before T0
		switch measure {
		case "down":
			job = speed.Job{Kind: "timeline", Warm: lead, Measure: sc.window() + 2*time.Second, Bucket: 10 * time.Millisecond, Sender: sender}
		case "new":
			lead = 2 * time.Second
			job = speed.Job{Kind: "train", Measure: lead + sc.window(), Bucket: 25 * time.Millisecond, Attempt: 3 * time.Second, Sender: sender}
		default:
			return harness(fmt.Errorf("unknown measure %q", measure))
		}
		job.Deadline = lead + sc.window() + 10*time.Second
		before := b.Health()
		speed.TakeStalls()
		var res speed.Result
		var runErr error
		var wg sync.WaitGroup
		wg.Add(1)
		launched := time.Now()
		go func() { defer wg.Done(); res, runErr = speed.Run(b, s, job) }()
		time.Sleep(time.Until(launched.Add(lead + 300*time.Millisecond)))
		// The events.
		t0 := time.Now()
		rec.T0 = t0.UnixNano()
		for i := range rec.SecondBytesAtT0 {
			rec.SecondBytesAtT0[i], rec.SecondPacketsAtT0[i] = paths.SecondBytes[i].Load(), paths.SecondPackets[i].Load()
		}
		var evErr error
		switch {
		case sc.Steady > 0: // no event
		case sc.Restore > 0:
			paths.Degrade(sc.DegradeLoss, sc.DegradeRate)
			time.Sleep(time.Until(t0.Add(sc.Restore)))
			paths.Degrade(0, 0)
			rec.Moved = time.Now().UnixNano() // the restoration, for the void rule's critical span
		case sc.DegradeLoss > 0:
			paths.Degrade(sc.DegradeLoss, sc.DegradeRate)
			time.Sleep(time.Until(t0.Add(sc.Move)))
			evErr = paths.MoveRoute()
			rec.Moved = time.Now().UnixNano()
			notify()
			rec.Notified = time.Now().UnixNano()
			time.Sleep(time.Until(t0.Add(sc.Kill)))
			if err := paths.Kill(); err != nil && evErr == nil {
				evErr = err
			}
			rec.Killed = time.Now().UnixNano()
		default:
			evErr = paths.Kill() // drops at once; the address and link follow, which moves the route too
			rec.Killed, rec.Moved = time.Now().UnixNano(), time.Now().UnixNano()
			notify()
			rec.Notified = time.Now().UnixNano()
		}
		wg.Wait()
		for i := range rec.SecondBytesEnd {
			rec.SecondBytesEnd[i] = paths.SecondBytes[i].Load()
		}
		if ctl != "" {
			rec.Client = clientStats(ctl)
		}
		if evErr != nil {
			return harness(evErr)
		}
		if why := void(b.Health().Since(before), speed.TakeStalls(), rec); why != "" {
			return harness(fmt.Errorf("void: %s", why))
		}
		if runErr != nil {
			return fmt.Errorf("%s: %w", measure, runErr)
		}
		rec.Begin, rec.BucketNs, rec.Samples, rec.DiedAt = res.Begin, res.BucketNs, res.Samples, res.DiedAt
		if rec.Begin == 0 || rec.T0 < rec.Begin+int64(time.Second) {
			return harness(fmt.Errorf("the events came before the transfer was under way"))
		}
		return nil
	}()
	var h harnessError
	switch {
	case errors.As(err, &h):
		rec.Harness = clip(err.Error())
	case err != nil:
		rec.Err = clip(err.Error())
	}
	if rec.Harness == "" {
		Figures(&rec)
	}
	return rec
}

// The cell's void rule. The speed cells void a bulk run on more than 1 + span/10 s bridge stalls (episodes of
// delivery lag above 5 ms), a rule made for goodput comparisons of a few percent. This container's host pauses the
// whole bridge for 5 to 20 ms about once a second (both directions at once, before T0 as often as after: measured
// with speed.TakeStalls), which voided most runs under that rule. What a stall can do to this cell's figures is
// bounded by its length and by where it falls, so the rule here is about both:
//
//   - no bridge queue overflow, no packet more than MaxStallLag late, and a delivery lag p99 of at most MaxLagP99;
//   - no stall from CriticalBefore before to CriticalAfter after an event (T0, the route move, the first path's
//     end): the spans in which resume_ms and first_ok_ms are decided;
//   - at most MaxStalls stalls in the run.
//
// A stall elsewhere delays packets by at most MaxStallLag once: under 0.3 % of the 10 s goodput window, and under
// 5 % of the smallest recover_ms the make-before-break rows show (≈ 500 ms).
const (
	MaxStallLag    = 25 * time.Millisecond
	MaxLagP99      = time.Millisecond
	CriticalBefore = 100 * time.Millisecond
	CriticalAfter  = 700 * time.Millisecond
	MaxStalls      = 24
)

func void(h speed.Health, stalls []speed.StallEvent, rec Record) string {
	if h.Overflow > 0 {
		return fmt.Sprintf("bridge queue overflow (%d packets)", h.Overflow)
	}
	if m := h.LargestLag; m > MaxStallLag { // since the bridge started: the session's start counts too
		return fmt.Sprintf("a packet was delivered %v late (more than %v)", m.Round(time.Millisecond), MaxStallLag)
	}
	if n := h.Packets(); n >= 1000 {
		if p99 := h.LagQuantile(0.99); p99 > MaxLagP99 {
			return fmt.Sprintf("bridge delivery lag p99 ≤ %v over %d packets exceeds %v", p99, n, MaxLagP99)
		}
	}
	if len(stalls) > MaxStalls {
		return fmt.Sprintf("%d bridge stalls, more than %d", len(stalls), MaxStalls)
	}
	for _, e := range stalls {
		for _, ev := range []int64{rec.T0, rec.Moved, rec.Killed} {
			if ev == 0 {
				continue
			}
			if d := time.Duration(e.At.UnixNano() - ev); d >= -CriticalBefore && d <= CriticalAfter {
				return fmt.Sprintf("a bridge stall (%v) %+v from an event", e.Lag.Round(time.Millisecond), d.Round(time.Millisecond))
			}
		}
	}
	return ""
}

func clip(s string) string {
	if len(s) > 600 {
		return s[:600] + "…"
	}
	return s
}

// clientStats asks the Solomon role for its counters.
func clientStats(ctl string) *speed.HandoverClientStats {
	file := ctl + ".stats"
	_ = os.Remove(file)
	if err := speed.HandoverSend(ctl, "stats "+file); err != nil {
		return nil
	}
	for range 100 {
		if b, err := os.ReadFile(file); err == nil {
			var st speed.HandoverClientStats
			if json.Unmarshal(b, &st) == nil {
				return &st
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

// bumpWireGuard sends a keepalive from the client's WireGuard device now.
func bumpWireGuard(b *speed.Bridge) {
	wg := func(args ...string) []byte {
		out, _ := exec.Command("ip", append([]string{"netns", "exec", b.ClientNS, "wg"}, args...)...).Output()
		return out
	}
	peer := strings.TrimSpace(string(wg("show", "wgc0", "peers")))
	if peer == "" {
		return
	}
	wg("set", "wgc0", "peer", peer, "persistent-keepalive", "0")
	wg("set", "wgc0", "peer", peer, "persistent-keepalive", "25")
}

// penalty is the figure of a run that never recovered inside the window, in ms.
const penalty = float64(Window / time.Millisecond)

// Figures computes rec.Values from its samples.
//
// Measure "down" (one running download; samples are bytes per bucket):
//   - pre_mbit: goodput over the 3 s before T0;
//   - goodput_mbit: goodput over the Window after T0;
//   - stall_ms: the longest time inside the Window without a received byte;
//   - recover_ms: from T0 to the start of the first 500 ms span (from T0+100 ms on) with at least half the second
//     path's rate (10 Mbit/s): back at speed, on whichever path;
//   - resume_ms: the end of the first silence after the last event (the first path's end), from T0: the first inner
//     byte that can only have crossed the new path. It is measured from the first empty bucket at or after the
//     kill, so bytes still in flight on the old path do not count. Window (10 000) when nothing arrived;
//   - survived: 1 when the connection was still delivering bytes after the first path's end (within the Window).
//
// Measure "new" (a new connection every bucket; samples are latencies in µs, -1 none):
//   - first_ok_ms: the earliest answer to an attempt started at or after T0, from T0;
//   - ok_share: the share of the attempts started in the Window that were answered;
//   - p50_ms, p95_ms: latency quantiles of the Window's attempts (an unanswered one counts as the attempt bound);
//   - outage_ms: the longest run of consecutive unanswered attempts in the Window, as time.
func Figures(rec *Record) {
	v := map[string]float64{}
	rec.Values = v
	if rec.Err != "" || len(rec.Samples) == 0 || rec.BucketNs == 0 {
		switch rec.Measure {
		case "down":
			v["goodput_mbit"], v["stall_ms"], v["resume_ms"], v["survived"], v["recover_ms"] = 0, penalty, penalty, 0, penalty
		case "new":
			v["first_ok_ms"], v["ok_share"], v["outage_ms"] = penalty, 0, penalty
		}
		return
	}
	bucket := time.Duration(rec.BucketNs)
	at := func(ns int64) int { return int((ns - rec.Begin) / rec.BucketNs) }
	i0 := at(rec.T0)
	window := Window
	for _, sc := range Scenarios {
		if sc.Key == rec.Scenario {
			window = sc.window()
		}
	}
	n := int(window / bucket)
	end := min(i0+n, len(rec.Samples))
	switch rec.Measure {
	case "down":
		sum := func(a, b int) (s int64) {
			for i := max(a, 0); i < min(b, len(rec.Samples)); i++ {
				s += rec.Samples[i]
			}
			return
		}
		v["pre_mbit"] = float64(sum(i0-int(3*time.Second/bucket), i0)) * 8 / 3 / 1e6
		v["goodput_mbit"] = float64(sum(i0, end)) * 8 / window.Seconds() / 1e6
		if c := rec.Client; c != nil {
			v["early_switches"], v["returns"] = float64(c.Warm.EarlySwitches), float64(c.Warm.Returns)
		}
		longest, run := 0, 0
		for i := i0; i < end; i++ {
			if rec.Samples[i] == 0 {
				run++
				longest = max(longest, run)
			} else {
				run = 0
			}
		}
		v["stall_ms"] = float64(time.Duration(longest) * bucket / time.Millisecond)
		// recover_ms: the start of the first 500 ms span, from T0+100 ms on, that carries at least half the second
		// path's rate.
		span := int(500 * time.Millisecond / bucket)
		need := Second.Down.RateBps / 2 / 8 / 2 // bytes in 500 ms at half the rate
		v["recover_ms"] = penalty
		for i := i0 + int(100*time.Millisecond/bucket); i+span <= end; i++ {
			if sum(i, i+span) >= need {
				v["recover_ms"] = float64(time.Duration(i-i0) * bucket / time.Millisecond)
				break
			}
		}
		if rec.Killed == 0 { // a control scenario: no handover to resume from
			v["survived"] = 0
			if sum(end-int(time.Second/bucket), end) > 0 {
				v["survived"] = 1
			}
			break
		}
		// The first silence at or after the kill, then the first byte after it.
		k := at(rec.Killed)
		for k < end && rec.Samples[k] != 0 {
			k++
		}
		resume := -1
		for i := k; i < end; i++ {
			if rec.Samples[i] != 0 {
				resume = i
				break
			}
		}
		v["resume_ms"], v["survived"] = penalty, 0
		if resume >= 0 {
			v["resume_ms"] = float64(time.Duration(resume-i0) * bucket / time.Millisecond)
			v["survived"] = 1
		} else if k >= end {
			// Never silent after the kill: the transfer ran through (resume is the kill itself).
			v["resume_ms"] = float64((rec.Killed - rec.T0) / int64(time.Millisecond))
			v["survived"] = 1
		}
	case "new":
		bound := float64(3 * time.Second / time.Millisecond)
		first, ok, total := penalty, 0, 0
		var lats []float64
		longest, run := 0, 0
		for i := max(i0+1, 0); i < min(i0+1+n, len(rec.Samples)); i++ {
			total++
			l := rec.Samples[i]
			if l < 0 {
				run++
				longest = max(longest, run)
				lats = append(lats, bound)
				continue
			}
			run = 0
			ok++
			ms := float64(l) / 1000
			lats = append(lats, ms)
			start := float64(rec.Begin+int64(i)*rec.BucketNs-rec.T0) / 1e6
			first = min(first, start+ms)
		}
		slices.Sort(lats)
		v["first_ok_ms"] = first
		if total > 0 {
			v["ok_share"] = float64(ok) / float64(total)
			v["p50_ms"], v["p95_ms"] = lats[len(lats)/2], lats[len(lats)*95/100]
		}
		v["outage_ms"] = float64(time.Duration(longest) * bucket / time.Millisecond)
	}
}

// Load reads OUT/runs.jsonl.
func Load(out string) ([]Record, error) {
	f, err := os.Open(filepath.Join(out, "runs.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var recs []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, err
		}
		recs = append(recs, r)
	}
	return recs, sc.Err()
}

// ErrStopped is Run ending at StopAfter with runs still to do (rerun the same command to continue).
var ErrStopped = errors.New("stopped at -stop-after; rerun to continue")

// Run runs the cell: N kept runs of every row in every scenario and measure, the rows interleaved run by run so a
// drift of the host touches them alike. It appends to OUT/runs.jsonl and resumes from it.
func Run(o Options) error {
	if o.Log == nil {
		o.Log = func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
	}
	if o.Sender == "" {
		o.Sender = "cubic"
	}
	if o.MaxRuns <= 0 {
		o.MaxRuns = 3 * o.N
	}
	rows, missing, err := Rows(o)
	if err != nil {
		return err
	}
	for _, m := range missing {
		o.Log("not built: %s", m)
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return err
	}
	have, err := Load(o.Out)
	if err != nil {
		return err
	}
	type key struct{ row, sc, m string }
	kept, tried := map[key]int{}, map[key]int{}
	for _, r := range have {
		k := key{r.Row, r.Scenario, r.Measure}
		tried[k] = max(tried[k], r.Index+1)
		if r.Harness == "" {
			kept[k]++
		}
	}
	f, err := os.OpenFile(filepath.Join(o.Out, "runs.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	started := time.Now()
	for {
		todo := false
		for _, sc := range Scenarios {
			if (len(o.Scenarios) > 0 && !slices.Contains(o.Scenarios, sc.Key)) || (len(o.Scenarios) == 0 && sc.control()) {
				continue
			}
			for _, m := range []string{"down", "new"} {
				if (len(o.Measures) > 0 && !slices.Contains(o.Measures, m)) || (len(sc.Measures) > 0 && !slices.Contains(sc.Measures, m)) {
					continue
				}
				for _, r := range rows {
					k := key{r.name, sc.Key, m}
					if kept[k] >= o.N || tried[k] >= o.MaxRuns {
						continue
					}
					if o.StopAfter > 0 && time.Since(started) > o.StopAfter {
						return ErrStopped
					}
					todo = true
					rec := runOne(r, sc, m, tried[k], o.Sender)
					tried[k]++
					if rec.Harness == "" {
						kept[k]++
					}
					line, _ := json.Marshal(rec)
					if _, err := f.Write(append(line, '\n')); err != nil {
						return err
					}
					o.Log("%s %s %-28s #%d: %s", sc.Key, m, r.name, rec.Index, brief(rec))
				}
			}
		}
		if !todo {
			return nil
		}
	}
}

func brief(r Record) string {
	if r.Harness != "" {
		return "HARNESS " + r.Harness
	}
	var parts []string
	keys := make([]string, 0, len(r.Values))
	for k := range r.Values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%.4g", k, r.Values[k]))
	}
	if r.Err != "" {
		parts = append(parts, "ERR "+r.Err)
	}
	return strings.Join(parts, " ")
}
