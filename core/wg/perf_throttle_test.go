package wg

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// perfThrottleCell is one path of TestPerfThrottle.
type perfThrottleCell struct {
	name string
	path perfPath
}

// perfThrottleCells polices the UDP carrier to 2 Mbit/s with an 8 KiB bucket
// in both directions while TCP passes at 50 Mbit/s, the same 40 ms path
// without the policer, and a path that is not throttled but bloated: UDP and
// TCP both behind 20 Mbit/s, UDP with a 250 ms queue (a loaded LTE cell or a
// DSL uplink), where the controller must not move QUIC to a new source port
// and runs at most one TCP A/B per verdict; all in 自动 (Config.Carriers
// nil-equivalent).
func perfThrottleCells() []perfThrottleCell {
	const rtt = 40 * time.Millisecond
	policed := perfImpair{delay: rtt / 2, rate: 2_000_000, burst: 8 << 10}
	tcp := perfImpair{delay: rtt / 2, rate: 50_000_000}
	open := perfImpair{delay: rtt / 2}
	bloat := perfImpair{delay: rtt / 2, rate: 20_000_000, queue: 250 * time.Millisecond}
	bloatTCP := perfImpair{delay: rtt / 2, rate: 20_000_000}
	auto := []Carrier{CarrierHTTPS3, CarrierTCP}
	cells := []perfThrottleCell{
		{"udp-policed-2mbit", perfPath{carrier: CarrierHTTPS3, carriers: auto, impaired: true,
			up: policed, down: policed, tcpUp: &tcp, tcpDown: &tcp}},
		{"clean", perfPath{carrier: CarrierHTTPS3, carriers: auto, impaired: true,
			up: open, down: open, tcpUp: &tcp, tcpDown: &tcp}},
		{"bloat-20mbit-250ms", perfPath{carrier: CarrierHTTPS3, carriers: auto, impaired: true,
			up: bloat, down: bloat, tcpUp: &bloatTCP, tcpDown: &bloatTCP}},
	}
	list := os.Getenv("CUVEN_PERF_CELLS")
	if list == "" {
		return cells
	}
	var selected []perfThrottleCell
	for _, cell := range cells {
		if slices.ContainsFunc(strings.Split(list, ","), func(s string) bool { return strings.Contains(cell.name, s) }) {
			selected = append(selected, cell)
		}
	}
	return selected
}

// perfCarrierChange is a carrier change, or with From and To empty a path
// migration (a new source port), seen by TestPerfThrottle's sampler.
type perfCarrierChange struct {
	At   float64 `json:"at_s"` // since the measurement started
	From string  `json:"from,omitempty"`
	To   string  `json:"to,omitempty"`
}

// TestPerfThrottle is the end-to-end check of the throttle controller
// (carriers_throttle.go) with its default durations: a bulk download through
// the real tunnel and relay in 自动, behind the cells of perfThrottleCells,
// for CUVEN_PERF_SECONDS (default 240 s: the 60 s dwell after the first
// carrier, a new source port, which a per-path policer ignores, another
// dwell, then the 15 s TCP A/B). It records when the carrier changes and the
// goodput before the first move to TCP and after it settled (5 s later).
func TestPerfThrottle(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(240 * time.Second)
	const warm = time.Second
	for _, cell := range perfThrottleCells() {
		t.Run(cell.name, func(t *testing.T) {
			for run := range perfRuns() {
				perfRunTunnel(t, fmt.Sprintf("run%d", run+1), cell.path, func(t *testing.T, env *perfEnv) {
					link := perfConnect(t, env)
					var (
						mu         sync.Mutex
						changes    []perfCarrierChange
						migrations []perfCarrierChange
					)
					started := time.Now()
					stop := make(chan struct{})
					var sampler sync.WaitGroup
					sampler.Go(func() {
						last, migrated := env.client.Carrier(), env.client.Counters().PathMigrations
						tick := time.NewTicker(100 * time.Millisecond)
						defer tick.Stop()
						for {
							select {
							case <-stop:
								return
							case <-tick.C:
							}
							at := time.Since(started).Seconds()
							mu.Lock()
							if now := env.client.Carrier(); now != last {
								changes = append(changes, perfCarrierChange{At: at, From: last, To: now})
								last = now
							}
							for n := env.client.Counters().PathMigrations; migrated < n; migrated++ {
								migrations = append(migrations, perfCarrierChange{At: at})
							}
							mu.Unlock()
						}
					})
					r := perfRunBulk(t, link, perfBulk{warm: warm, measure: measure})
					close(stop)
					sampler.Wait()
					// The series starts after the dial and the warm-up;
					// shift the changes onto its clock.
					offset := r["dial_ms"].(float64)/1000 + warm.Seconds()
					for _, list := range [][]perfCarrierChange{changes, migrations} {
						for i := range list {
							list[i].At = perfRound(list[i].At-offset, 1)
						}
					}
					series := r["series_mbit"].([]float64)
					mean := func(from, to float64) float64 {
						var sum float64
						n := 0
						for i, v := range series {
							if at := 0.5 * float64(i); at >= from && at+0.5 <= to {
								sum += v
								n++
							}
						}
						if n == 0 {
							return 0
						}
						return perfRound(sum/float64(n), 2)
					}
					end := r["seconds"].(float64)
					r["cell"], r["run"], r["workload"] = cell.name, run+1, "throttle"
					up, down := cell.path.tcpImpairs()
					r["tcp_rate_mbit"] = perfRound(float64(down.rate)/1e6, 2)
					r["tcp_up_rate_mbit"] = perfRound(float64(up.rate)/1e6, 2)
					r["carrier_changes"] = changes
					r["migrations"] = migrations
					r["carrier_fallbacks"] = env.client.Counters().CarrierFallbacks
					toTCP := slices.IndexFunc(changes, func(c perfCarrierChange) bool { return c.To == "tcp" })
					if toTCP < 0 {
						r["goodput_quic_mbit"] = mean(5, end)
					} else {
						at := changes[toTCP].At
						r["to_tcp_s"] = at
						r["goodput_before_mbit"] = mean(5, at)
						r["goodput_after_mbit"] = mean(at+5, end)
					}
					perfRecord(t, r)
				})
			}
		})
	}
}
