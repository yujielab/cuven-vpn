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

// Cell is one protocol on one path.
type Cell struct {
	Protocol, Path string
	Summary        Summary
	Err            string
}

// withSession runs f with p up on a fresh bridge for path, the origin started.
func withSession(name string, path Path, p Protocol, seed uint64, f func(b *Bridge, s Session) error) error {
	b, err := StartBridge(name, path, seed)
	if err != nil {
		return err
	}
	defer b.Close()
	stop, err := StartOrigin(b)
	if err != nil {
		return err
	}
	defer stop()
	s, err := p.Start(b)
	if err != nil {
		return fmt.Errorf("start %s: %w", p.Name(), err)
	}
	defer s.Stop()
	return f(b, s)
}

// PageCell loads the same 50-host page runs times after one warm-up load, through one session.
func PageCell(name string, path Path, p Protocol, runs int) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var times []float64
	failed := 0
	err := withSession(name, path, p, 7, func(b *Bridge, s Session) error {
		job := Job{Kind: "page", Seed: 1, Hosts: 50, Deadline: 120 * time.Second}
		if _, err := Run(b, s, job); err != nil {
			return fmt.Errorf("warm-up page: %w", err)
		}
		for range runs {
			r, err := Run(b, s, job)
			if err != nil {
				failed++
				continue
			}
			times = append(times, r.Seconds)
		}
		return nil
	})
	if err != nil {
		cell.Err = err.Error()
	}
	cell.Summary = Summarize(times, failed, "s")
	return cell
}

// ConnectCells measures cold connect (client launch to the first inner response byte, a fresh client process with
// no session state) and warm connect (a new inner connection on the running tunnel), runs times each.
func ConnectCells(name string, path Path, p Protocol, runs int) (cold, warm Cell) {
	cold = Cell{Protocol: p.Name(), Path: path.Name}
	warm = cold
	var coldT, warmT []float64
	coldFailed, warmFailed := 0, 0
	err := withSession(name, path, p, 11, func(b *Bridge, s Session) error {
		job := Job{Kind: "connect", Deadline: 30 * time.Second}
		for range runs {
			var launch time.Duration
			if s.RestartClient != nil {
				d, err := s.RestartClient()
				if err != nil {
					coldFailed++
					continue
				}
				launch = d
			}
			r, err := Run(b, s, job)
			if err != nil {
				coldFailed++
				continue
			}
			coldT = append(coldT, launch.Seconds()+r.Seconds)
		}
		if _, err := Run(b, s, job); err != nil {
			return fmt.Errorf("warm-up connect: %w", err)
		}
		for range runs {
			r, err := Run(b, s, job)
			if err != nil {
				warmFailed++
				continue
			}
			warmT = append(warmT, r.Seconds)
		}
		return nil
	})
	if err != nil {
		cold.Err, warm.Err = err.Error(), err.Error()
	}
	cold.Summary = Summarize(coldT, coldFailed, "s")
	warm.Summary = Summarize(warmT, warmFailed, "s")
	return cold, warm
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
			switch {
			case !ok:
				b.WriteString(" — |")
			case c.Err != "" && c.Summary.N == 0:
				fmt.Fprintf(&b, " error: %s |", strings.ReplaceAll(c.Err, "|", "/"))
			default:
				fmt.Fprintf(&b, " %s |", c.Summary.Fmt(scale, digits))
			}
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

// BulkCell runs runs bulk transfers in one direction (each a fresh connection on one session), measure long after
// the warm-up, and summarizes the goodput in Mbit/s.
func BulkCell(name string, path Path, p Protocol, up bool, runs int, measure time.Duration) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var rates []float64
	failed := 0
	kind := map[bool]string{false: "down", true: "up"}[up]
	err := withSession(name, path, p, 13, func(b *Bridge, s Session) error {
		job := Job{Kind: kind, Warm: warmFor(path), Measure: measure, Deadline: warmFor(path) + measure + time.Minute}
		for range runs {
			r, err := Run(b, s, job)
			if err != nil {
				failed++
				continue
			}
			rates = append(rates, r.Mbit)
		}
		return nil
	})
	if err != nil {
		cell.Err = err.Error()
	}
	cell.Summary = Summarize(rates, failed, "Mbit/s")
	return cell
}

// RPMCell runs runs bulk downloads, each with RTT probes on a separate idle connection during the window, and
// summarizes RPM = 60 000 / the run's median probe round trip in ms (RFC-draft responsiveness, application level).
func RPMCell(name string, path Path, p Protocol, runs int, measure time.Duration) Cell {
	cell := Cell{Protocol: p.Name(), Path: path.Name}
	var rpms []float64
	failed := 0
	err := withSession(name, path, p, 17, func(b *Bridge, s Session) error {
		job := Job{Kind: "rpm", Warm: warmFor(path), Measure: measure, Deadline: warmFor(path) + measure + time.Minute}
		for range runs {
			r, err := Run(b, s, job)
			if err != nil || len(r.RTTs) == 0 {
				failed++
				continue
			}
			rtts := append([]float64(nil), r.RTTs...)
			slices.Sort(rtts)
			rpms = append(rpms, 60_000/quantile(rtts, 0.5))
		}
		return nil
	})
	if err != nil {
		cell.Err = err.Error()
	}
	cell.Summary = Summarize(rpms, failed, "RPM")
	return cell
}
