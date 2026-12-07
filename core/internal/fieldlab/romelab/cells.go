//go:build fieldlab && advlab && linux

package romelab

// The cell runner romelab was written against (fieldlab/speed at 2e9d5dd5, before the scorecard rework): one
// protocol on one path, n fresh sessions, a censored summary. romelab keeps its own copy so its tables stay
// comparable with the results measured on claude/dazzling-cannon-a8slgc; fieldlab's own cells use the scorecard.

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// Cell is one protocol on one path with one sender.
type Cell struct {
	Protocol, Path string
	Summary        Summary
	// Errs are the distinct errors of failed runs, always shown.
	Errs []string
	// Void counts runs discarded because the bridge, not the path, limited them; LagP99 is the worst run's bridge
	// delivery lag p99 among the kept runs.
	Void   int
	LagP99 time.Duration
	// Note is extra context for the cell (the bulk goodput beside an RPM).
	Note string
}

func (c *Cell) fail(err error) {
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:160] + "…"
	}
	if !slices.Contains(c.Errs, msg) {
		c.Errs = append(c.Errs, msg)
	}
}

// measure runs one job and checks the bridge's health over it: a run the bridge limited is void, not a result.
func (c *Cell) measure(b *speed.Bridge, s speed.Session, job speed.Job) (speed.Result, bool) {
	before := b.Health()
	r, err := speed.Run(b, s, job)
	h := b.Health().Since(before)
	if why := h.Void(); why != "" {
		c.Void++
		c.fail(fmt.Errorf("void: %s", why))
		return r, false
	}
	if err != nil {
		c.fail(err)
		return r, false
	}
	c.LagP99 = max(c.LagP99, h.LagQuantile(0.99))
	return r, true
}

// Settings are what every cell of a run shares.
type Settings struct {
	// Runs is n: each run is a fresh bridge, origin and session, so the interval covers session-to-session spread.
	Runs int
	// Sender is the TCP congestion control of the origin and the driver (the inner TCP's, for tunnels).
	Sender string
	// Measure is the bulk window after warm-up.
	Measure time.Duration
}

var bridgeSeq int

// withSession runs f with p up on a fresh bridge for path, the origin started.
func withSession(path speed.Path, p speed.Protocol, set Settings, seed uint64, f func(b *speed.Bridge, s speed.Session) error) error {
	bridgeSeq++
	b, err := speed.StartBridge(fmt.Sprintf("r%d", bridgeSeq%10000), path, seed)
	if err != nil {
		return err
	}
	defer b.Close()
	stop, err := speed.StartOrigin(b, set.Sender)
	if err != nil {
		return err
	}
	defer stop()
	s, err := p.Start(b)
	if err != nil {
		return fmt.Errorf("start %s: %w", p.Name(), err)
	}
	defer s.Stop()
	if err := speed.CheckVia(b, s); err != nil {
		return err
	}
	return f(b, s)
}

// PageCell loads the same 50-host page once per run, each run on a fresh session after one warm-up load.
func PageCell(path speed.Path, p speed.Protocol, set Settings) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var times []float64
	failed := 0
	for run := range set.Runs {
		ok := false
		err := withSession(path, p, set, uint64(1000+run), func(b *speed.Bridge, s speed.Session) error {
			job := speed.Job{Kind: "page", Seed: 1, Hosts: 50, Deadline: 120 * time.Second, Sender: set.Sender}
			if _, err := speed.Run(b, s, job); err != nil {
				return fmt.Errorf("warm-up page: %w", err)
			}
			if r, good := cell.measure(b, s, job); good {
				times, ok = append(times, r.Seconds), true
			}
			return nil
		})
		if err != nil {
			cell.fail(err)
		}
		if !ok {
			failed++
		}
	}
	cell.Summary = Summarize(times, failed, "s", false)
	return cell
}

// ConnectResult is the connect cells of one protocol on one path.
type ConnectResult struct {
	// Cold is client launch to the first inner response byte, a fresh client process with no session state.
	Cold Cell
	// Launch is the cold connect's launch-to-ready part (process start, and the handshake for rows that finish it
	// before ready); Wire the part from the client's first packet on the wire to the first response byte.
	Launch, Wire Cell
	// Warm is a new inner connection on the running tunnel, to its first response byte.
	Warm Cell
}

// ConnectCells runs one cold and one warm connect per run, each run on a fresh session.
func ConnectCells(path speed.Path, p speed.Protocol, set Settings) ConnectResult {
	c := Cell{Protocol: p.Name(), Path: path.Name}
	res := ConnectResult{Cold: c, Launch: c, Wire: c, Warm: c}
	var cold, launch, wire, warm []float64
	coldFailed, warmFailed := 0, 0
	for run := range set.Runs {
		coldOK, warmOK := false, false
		err := withSession(path, p, set, uint64(2000+run), func(b *speed.Bridge, s speed.Session) error {
			job := speed.Job{Kind: "connect", Deadline: 30 * time.Second, Sender: set.Sender}
			var d time.Duration
			if s.RestartClient != nil {
				var err error
				if d, err = s.RestartClient(b.ArmFirstUp); err != nil {
					return fmt.Errorf("restart client: %w", err)
				}
			} else {
				b.ArmFirstUp()
			}
			if r, ok := res.Cold.measure(b, s, job); ok {
				cold = append(cold, d.Seconds()+r.Seconds)
				launch = append(launch, d.Seconds())
				if first := b.FirstUp(); !first.IsZero() {
					wire = append(wire, time.Unix(0, r.End).Sub(first).Seconds())
				}
				coldOK = true
			}
			if _, err := speed.Run(b, s, job); err != nil {
				return fmt.Errorf("warm-up connect: %w", err)
			}
			if r, ok := res.Warm.measure(b, s, job); ok {
				warm, warmOK = append(warm, r.Seconds), true
			}
			return nil
		})
		if err != nil {
			res.Cold.fail(err)
			res.Warm.fail(err)
		}
		if !coldOK {
			coldFailed++
		}
		if !warmOK {
			warmFailed++
		}
	}
	res.Cold.Summary = Summarize(cold, coldFailed, "s", false)
	res.Launch.Summary = Summarize(launch, coldFailed, "s", false)
	res.Wire.Summary = Summarize(wire, coldFailed+len(cold)-len(wire), "s", false)
	res.Warm.Summary = Summarize(warm, warmFailed, "s", false)
	return res
}

// Table renders cells as a Markdown table, protocols down and paths across, in scale units.
func Table(title string, protocols []speed.Protocol, paths []speed.Path, cells map[[2]string]Cell, scale float64, unit string, digits int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s — p50 / p95 %s (mean [95 %% CI], n)\n\n| speed.Protocol |", title, unit)
	for _, p := range paths {
		fmt.Fprintf(&b, " %s |", p.Name)
	}
	b.WriteString("\n|---|")
	for range paths {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	for _, pr := range protocols {
		fmt.Fprintf(&b, "| %s |", pr.Name())
		for _, p := range paths {
			c, ok := cells[[2]string{pr.Name(), p.Name}]
			if !ok {
				b.WriteString(" — |")
				continue
			}
			text := c.Summary.Fmt(scale, digits)
			if c.Void > 0 {
				text += fmt.Sprintf(" (%d void)", c.Void)
			}
			if c.Note != "" {
				text += "; " + c.Note
			}
			if len(c.Errs) > 0 {
				text += "; errors: " + strings.Join(c.Errs, "; ")
			}
			fmt.Fprintf(&b, " %s |", strings.ReplaceAll(text, "|", "/"))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// warmFor is the bulk warm-up: at least 20 round trips and 5 s.
func warmFor(p speed.Path) time.Duration { return max(5*time.Second, 20*2*p.Up.Delay) }

// BulkCell runs one bulk transfer in one direction per run, each on a fresh session, Measure long after the
// warm-up, and summarizes the goodput in Mbit/s.
func BulkCell(path speed.Path, p speed.Protocol, up bool, set Settings) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var rates []float64
	failed := 0
	kind := map[bool]string{false: "down", true: "up"}[up]
	for run := range set.Runs {
		ok := false
		err := withSession(path, p, set, uint64(3000+run), func(b *speed.Bridge, s speed.Session) error {
			job := speed.Job{Kind: kind, Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
			if r, good := cell.measure(b, s, job); good {
				rates, ok = append(rates, r.Mbit), true
			}
			return nil
		})
		if err != nil {
			cell.fail(err)
		}
		if !ok {
			failed++
		}
	}
	cell.Summary = Summarize(rates, failed, "Mbit/s", true)
	return cell
}

// RPMCell runs one bulk download per run, each on a fresh session, with 1-byte round trips on a separate idle
// connection every 100 ms during the window. A run counts only while the download kept at least a tenth of the
// line rate through the window (so the probes saw a loaded line). The figure is 60 000 / the run's median probe
// round trip in ms: application-level round trips per minute under load, not the IETF draft's trimmed mean of
// handshake and in-flow probes.
func RPMCell(path speed.Path, p speed.Protocol, set Settings) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var rpms, goodputs []float64
	failed := 0
	floor := float64(path.Down.RateBps) / 1e6 / 10
	for run := range set.Runs {
		ok := false
		err := withSession(path, p, set, uint64(4000+run), func(b *speed.Bridge, s speed.Session) error {
			job := speed.Job{Kind: "rpm", Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
			r, good := cell.measure(b, s, job)
			switch {
			case !good:
			case len(r.RTTs) == 0:
				cell.fail(fmt.Errorf("no probe answered"))
			case floor > 0 && r.Mbit < floor:
				cell.fail(fmt.Errorf("download at %.1f Mbit/s did not load the line", r.Mbit))
			default:
				rtts := slices.Clone(r.RTTs)
				slices.Sort(rtts)
				rpms, goodputs, ok = append(rpms, 60_000/quantile(rtts, 0.5)), append(goodputs, r.Mbit), true
			}
			return nil
		})
		if err != nil {
			cell.fail(err)
		}
		if !ok {
			failed++
		}
	}
	cell.Summary = Summarize(rpms, failed, "RPM", true)
	if g := Summarize(goodputs, 0, "Mbit/s", true); g.N > 0 {
		cell.Note = fmt.Sprintf("download %.1f Mbit/s", g.Mean)
	}
	return cell
}

// Summary is n measurements of one cell. Failed runs are censored, not dropped: in the quantiles they count as
// never finishing (+Inf for times, 0 for rates), so a row that sometimes fails cannot look better for it. The mean
// and its 95 % interval are over the completed runs only, and a cell with any failure supports no lead claim.
type Summary struct {
	N            int // completed runs
	Failed       int
	Mean, Lo, Hi float64 // mean of completed runs and its 95 % interval (Student's t); NaN interval when N < 2
	P50, P95     float64
	Min, Max     float64
	Unit         string
	// HigherIsBetter says which way a failure is censored.
	HigherIsBetter bool
}

// Summarize is the summary of values; failed counts the runs that produced none. higherIsBetter is true for rates.
func Summarize(values []float64, failed int, unit string, higherIsBetter bool) Summary {
	s := Summary{N: len(values), Failed: failed, Unit: unit, HigherIsBetter: higherIsBetter}
	if len(values) == 0 {
		return s
	}
	v := slices.Clone(values)
	slices.Sort(v)
	var sum float64
	for _, x := range v {
		sum += x
	}
	s.Mean = sum / float64(len(v))
	s.Min, s.Max = v[0], v[len(v)-1]
	censored := slices.Clone(v)
	for range failed {
		if higherIsBetter {
			censored = append(censored, 0)
		} else {
			censored = append(censored, math.Inf(1))
		}
	}
	slices.Sort(censored)
	s.P50, s.P95 = quantile(censored, 0.5), quantile(censored, 0.95)
	if len(v) > 1 {
		var ss float64
		for _, x := range v {
			ss += (x - s.Mean) * (x - s.Mean)
		}
		half := tCrit95(len(v)-1) * math.Sqrt(ss/float64(len(v)-1)) / math.Sqrt(float64(len(v)))
		s.Lo, s.Hi = s.Mean-half, s.Mean+half
	} else {
		s.Lo, s.Hi = math.NaN(), math.NaN()
	}
	return s
}

// quantile is the linear-interpolation quantile (type 7) of sorted v.
func quantile(v []float64, q float64) float64 {
	pos := q * float64(len(v)-1)
	i := int(pos)
	if i+1 >= len(v) {
		return v[len(v)-1]
	}
	if math.IsInf(v[i+1], 1) {
		if pos == float64(i) {
			return v[i]
		}
		return math.Inf(1)
	}
	return v[i] + (pos-float64(i))*(v[i+1]-v[i])
}

// tCrit95 is the two-sided 95 % critical value of Student's t with df degrees of freedom.
func tCrit95(df int) float64 {
	table := []float64{0, 12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
		2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
		2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042}
	if df < len(table) {
		return table[df]
	}
	return 1.96 + 2.4/float64(df) // within 0.002 of the exact value above df = 30
}

// Fmt renders a summary for a table: "p50 / p95 (mean [lo, hi], n)".
func (s Summary) Fmt(scale float64, digits int) string {
	if s.N == 0 {
		return fmt.Sprintf("failed (%d)", s.Failed)
	}
	f := func(x float64) string {
		switch {
		case math.IsInf(x, 1):
			return "∞"
		case math.IsNaN(x):
			return "—"
		}
		return fmt.Sprintf("%.*f", digits, x*scale)
	}
	failed := ""
	if s.Failed > 0 {
		failed = fmt.Sprintf(", **%d failed: no lead claim**", s.Failed)
	}
	return fmt.Sprintf("%s / %s (%s [%s, %s], n=%d%s)", f(s.P50), f(s.P95), f(s.Mean), f(s.Lo), f(s.Hi), s.N, failed)
}
