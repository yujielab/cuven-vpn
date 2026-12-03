//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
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
