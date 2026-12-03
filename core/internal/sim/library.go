//go:build sim

package sim

import (
	"fmt"
	"time"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// Library returns the throttle lab's training and evaluation cells: variants of the built-in cells across rates,
// bursts, delays and loss levels. held selects the held-out half: every other cell of the sweeps, so the held-out
// cells are combinations of rate, bucket depth, queue and delay that the training half never runs (each rate and
// depth alone also occurs in training); only the random-loss levels are values the training never sees.
func Library(held bool) []Cell {
	const d = 90 * time.Second
	pick := func(i int) bool { return (i%2 == 1) == held }
	var out []Cell
	rtts := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond, 150 * time.Millisecond}
	i := 0
	// Policers: per-flow token buckets on UDP downstream, across rates and bucket depths.
	for _, mbit := range []int64{1, 2, 3, 5, 7, 8, 10, 12, 15, 20} {
		for _, burst := range []int{8 << 10, 32 << 10, 64 << 10} {
			i++
			if !pick(i) {
				continue
			}
			rtt := rtts[i%len(rtts)]
			base := line(100e6, rtt)
			down := base
			down.PolicerBps, down.PolicerBurst = mbit*1e6, burst
			out = append(out, Cell{Name: fmt.Sprintf("policed-%dmbit-%dk-%dms", mbit, burst>>10, rtt/time.Millisecond), Duration: d,
				Phases: []Phase{{Up: base, Down: down, Class: pathclass.Policed}}})
		}
	}
	// Saturated lines with buffers from a bandwidth-delay product to a second: a bottleneck queue, not throttling.
	for _, mbit := range []int64{1, 2, 5, 10, 20} {
		for _, queue := range []time.Duration{0, 250 * time.Millisecond, time.Second} {
			i++
			if !pick(i) {
				continue
			}
			rtt := rtts[i%len(rtts)]
			l := line(mbit*1e6, rtt)
			if queue > 0 {
				l.QueueBytes = int(mbit * 1e6 / 8 * int64(queue) / int64(time.Second))
			} else {
				l.QueueBytes = max(int(mbit*1e6/8*int64(rtt)/int64(time.Second)), 3000)
			}
			out = append(out, Cell{Name: fmt.Sprintf("bottleneck-%dmbit-%dms-q%dms", mbit, rtt/time.Millisecond, queue/time.Millisecond), Duration: d,
				Phases: []Phase{{Up: l, Down: l, Class: pathclass.Queue}}})
		}
	}
	// Random loss.
	for _, loss := range []float64{0.002, 0.005, 0.01, 0.015, 0.02, 0.03, 0.05} {
		i++
		if !pick(i) {
			continue
		}
		rtt := rtts[i%len(rtts)]
		base := line(50e6, rtt)
		down := base
		down.Loss = loss
		class := pathclass.Lossy
		if loss < 0.005 {
			class = pathclass.Clean // residual loss of an ordinary line
		}
		out = append(out, Cell{Name: fmt.Sprintf("lossy-%.1fpct-%dms", loss*100, rtt/time.Millisecond), Duration: d,
			Phases: []Phase{{Up: base, Down: down, Class: class}}})
	}
	// Clean lines: fast, jittery, app-limited.
	for _, rtt := range rtts {
		i++
		if !pick(i) {
			continue
		}
		base := line(50e6, rtt)
		jitter := base
		jitter.Jitter = rtt / 2
		out = append(out,
			Cell{Name: fmt.Sprintf("clean-%dms", rtt/time.Millisecond), Duration: d, Phases: []Phase{{Up: base, Down: base, Class: pathclass.Clean}}},
			Cell{Name: fmt.Sprintf("jitter-%dms", rtt/time.Millisecond), Duration: d, Phases: []Phase{{Up: base, Down: jitter, Class: pathclass.Clean}}},
			Cell{Name: fmt.Sprintf("app-limited-%dms", rtt/time.Millisecond), Workload: AppLimited, RateBps: 3e6, Duration: d,
				Phases: []Phase{{Up: base, Down: base, Class: pathclass.Clean}}})
	}
	return out
}
