//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
)

const mbit = 1_000_000

// symmetric is a path with the same configuration both ways: RTT split evenly, the same rate and loss.
func symmetric(name string, rtt time.Duration, rate int64, loss float64, ge *emulate.GilbertElliott) Path {
	c := emulate.Config{Delay: rtt / 2, RateBps: rate, Loss: loss, GE: ge}
	return Path{Name: name, Up: c, Down: c}
}

// bursty is the Gilbert-Elliott cell: a 1 % chance per packet of entering a bad state that loses half its packets
// and is left with 25 % per packet (mean burst 4 packets). The stationary loss is 0.01/0.26 × 0.5 ≈ 1.9 %.
var bursty = &emulate.GilbertElliott{PGoodToBad: 0.01, PBadToGood: 0.25, LossBad: 0.5}

// PagePaths are the page-load cells: 20 Mbit/s, clean at 80 and 200 ms, random loss of 1 and 3 % and bursty loss
// at 80 ms (loss in both directions).
func PagePaths() []Path {
	return []Path{
		symmetric("clean 80 ms", 80*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 200 ms", 200*time.Millisecond, 20*mbit, 0, nil),
		symmetric("1 % loss, 80 ms", 80*time.Millisecond, 20*mbit, 0.01, nil),
		symmetric("3 % loss, 80 ms", 80*time.Millisecond, 20*mbit, 0.03, nil),
		symmetric("bursty (GE ≈ 1.9 %), 80 ms", 80*time.Millisecond, 20*mbit, 0, bursty),
	}
}

// ConnectPaths are the connect-time cells: clean 20 Mbit/s at 20, 80 and 200 ms.
func ConnectPaths() []Path {
	return []Path{
		symmetric("20 ms", 20*time.Millisecond, 20*mbit, 0, nil),
		symmetric("80 ms", 80*time.Millisecond, 20*mbit, 0, nil),
		symmetric("200 ms", 200*time.Millisecond, 20*mbit, 0, nil),
	}
}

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
func (c *Cell) measure(b *Bridge, s Session, job Job) (Result, bool) {
	before := b.Health()
	r, err := Run(b, s, job)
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
func withSession(path Path, p Protocol, set Settings, seed uint64, f func(b *Bridge, s Session) error) error {
	bridgeSeq++
	b, err := StartBridge(fmt.Sprintf("r%d", bridgeSeq%10000), path, seed)
	if err != nil {
		return err
	}
	defer b.Close()
	stop, err := StartOrigin(b, set.Sender)
	if err != nil {
		return err
	}
	defer stop()
	s, err := p.Start(b)
	if err != nil {
		return fmt.Errorf("start %s: %w", p.Name(), err)
	}
	defer s.Stop()
	if err := CheckVia(b, s); err != nil {
		return err
	}
	return f(b, s)
}

// PageCell loads the same 50-host page once per run, each run on a fresh session after one warm-up load.
func PageCell(path Path, p Protocol, set Settings) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var times []float64
	failed := 0
	for run := range set.Runs {
		ok := false
		err := withSession(path, p, set, uint64(1000+run), func(b *Bridge, s Session) error {
			job := Job{Kind: "page", Seed: 1, Hosts: 50, Deadline: 120 * time.Second, Sender: set.Sender}
			if _, err := Run(b, s, job); err != nil {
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
func ConnectCells(path Path, p Protocol, set Settings) ConnectResult {
	c := Cell{Protocol: p.Name(), Path: path.Name}
	res := ConnectResult{Cold: c, Launch: c, Wire: c, Warm: c}
	var cold, launch, wire, warm []float64
	coldFailed, warmFailed := 0, 0
	for run := range set.Runs {
		coldOK, warmOK := false, false
		err := withSession(path, p, set, uint64(2000+run), func(b *Bridge, s Session) error {
			job := Job{Kind: "connect", Deadline: 30 * time.Second, Sender: set.Sender}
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
			if _, err := Run(b, s, job); err != nil {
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
func Table(title string, protocols []Protocol, paths []Path, cells map[[2]string]Cell, scale float64, unit string, digits int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s — p50 / p95 %s (mean [95 %% CI], n)\n\n| Protocol |", title, unit)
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

// BulkPaths are DESIGN18's bulk cells: clean 20 and 100 Mbit/s at 20, 80 and 200 ms; random loss of 1, 3 and 10 %
// at 20 Mbit/s, 80 ms; a 10 Mbit/s token-bucket policer (30 KB burst, everything matched) on a 100 Mbit/s, 80 ms
// line; a 1 s drop-tail FIFO on a 20 Mbit/s, 80 ms line (bloat); and a QUIC-only throttle: a 1 Mbit/s policer on
// QUIC packets only, on a 100 Mbit/s, 80 ms line.
func BulkPaths() []Path {
	policed := symmetric("policer 10 Mbit/s", 80*time.Millisecond, 100*mbit, 0, nil)
	policed.Up.Policers = []emulate.Policer{{Scope: emulate.ScopeLink, Bps: 10 * mbit, Burst: 30_000}}
	policed.Down.Policers = policed.Up.Policers
	bloat := symmetric("bloat 1 s FIFO", 80*time.Millisecond, 20*mbit, 0, nil)
	bloat.Up.QueueBytes, bloat.Down.QueueBytes = 20*mbit/8, 20*mbit/8
	quic := symmetric("QUIC-only throttle 1 Mbit/s", 80*time.Millisecond, 100*mbit, 0, nil)
	quic.Up.Policers = []emulate.Policer{{Scope: emulate.ScopeLink, Match: emulate.MatchQUIC, Bps: 1 * mbit, Burst: 30_000}}
	quic.Down.Policers = quic.Up.Policers
	return []Path{
		symmetric("clean 20 Mbit/s 20 ms", 20*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 20 Mbit/s 80 ms", 80*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 20 Mbit/s 200 ms", 200*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 100 Mbit/s 20 ms", 20*time.Millisecond, 100*mbit, 0, nil),
		symmetric("clean 100 Mbit/s 80 ms", 80*time.Millisecond, 100*mbit, 0, nil),
		symmetric("clean 100 Mbit/s 200 ms", 200*time.Millisecond, 100*mbit, 0, nil),
		symmetric("1 % loss", 80*time.Millisecond, 20*mbit, 0.01, nil),
		symmetric("3 % loss", 80*time.Millisecond, 20*mbit, 0.03, nil),
		symmetric("10 % loss", 80*time.Millisecond, 20*mbit, 0.10, nil),
		policed, bloat, quic,
	}
}

// RPMPaths are the working-latency cells: clean 20 Mbit/s at 80 ms, and the same line with a 1 s FIFO.
func RPMPaths() []Path {
	bloat := symmetric("bloat 1 s FIFO", 80*time.Millisecond, 20*mbit, 0, nil)
	bloat.Up.QueueBytes, bloat.Down.QueueBytes = 20*mbit/8, 20*mbit/8
	return []Path{symmetric("clean 20 Mbit/s 80 ms", 80*time.Millisecond, 20*mbit, 0, nil), bloat}
}

// warmFor is the bulk warm-up: at least 20 round trips and 5 s.
func warmFor(p Path) time.Duration { return max(5*time.Second, 20*2*p.Up.Delay) }

// BulkCell runs one bulk transfer in one direction per run, each on a fresh session, Measure long after the
// warm-up, and summarizes the goodput in Mbit/s.
func BulkCell(path Path, p Protocol, up bool, set Settings) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var rates []float64
	failed := 0
	kind := map[bool]string{false: "down", true: "up"}[up]
	for run := range set.Runs {
		ok := false
		err := withSession(path, p, set, uint64(3000+run), func(b *Bridge, s Session) error {
			job := Job{Kind: kind, Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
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
func RPMCell(path Path, p Protocol, set Settings) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var rpms, goodputs []float64
	failed := 0
	floor := float64(path.Down.RateBps) / 1e6 / 10
	for run := range set.Runs {
		ok := false
		err := withSession(path, p, set, uint64(4000+run), func(b *Bridge, s Session) error {
			job := Job{Kind: "rpm", Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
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

// UpMbps and DownMbps are the path's bottleneck rates in Mbit/s (0: unlimited), for rows such as Hysteria 2 Brutal
// that are configured with the line's rate.
func (p Path) UpMbps() int   { return int(p.Up.RateBps / mbit) }
func (p Path) DownMbps() int { return int(p.Down.RateBps / mbit) }
