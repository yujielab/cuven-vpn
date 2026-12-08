//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"slices"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// LatencyCells are RPMCell's run (a bulk transfer with a 1-byte application round trip every 100 ms on a second
// connection) reported as three cells from the same runs: the probes' median round trip, their 95th percentile
// (nearest rank) and the bulk goodput during the probes. A working-latency lead has to hold the goodput too, so
// the pair is measured together. A run whose bulk did not keep a tenth of the line rate does not count.
func LatencyCells(path Path, protocols []Protocol, set Settings, up bool) []fieldlab.Cell {
	dir, kind, rate := "download", "rpm", path.Down.RateBps
	if up {
		dir, kind, rate = "upload", "rpm-up", path.Up.RateBps
	}
	p50 := newCell("working latency p50 ("+dir+"), "+path.Name, "median application round trip under a bulk "+dir, "ms", false, path, protocols, set)
	p95 := newCell("working latency p95 ("+dir+"), "+path.Name, "95th percentile (nearest rank) application round trip under a bulk "+dir, "ms", false, path, protocols, set)
	good := newCell("goodput under probes ("+dir+"), "+path.Name, fmt.Sprintf("bulk %s goodput over the %v probe window", dir, set.Measure), "Mbit/s", true, path, protocols, set)
	floor := float64(rate) / 1e6 / 10
	notRun := preflight(path, protocols, set)
	for _, c := range []*fieldlab.Cell{&p50, &p95, &good} {
		prepare(c, notRun)
	}
	type extra struct{ p95, good fieldlab.Run }
	extras := map[[2]int]extra{}
	runCell(&p50, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var mid, tail, mbit float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: kind, Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
			r, err := measure(b, s, job)
			switch {
			case err != nil:
				return err
			case len(r.RTTs) == 0:
				return fmt.Errorf("no probe answered")
			case floor > 0 && r.Mbit < floor:
				return fmt.Errorf("bulk %s at %.1f Mbit/s did not load the line", kind, r.Mbit)
			}
			rtts := slices.Clone(r.RTTs)
			mid, tail, mbit = Quantile(rtts, 0.5), Quantile(rtts, 0.95), r.Mbit
			return nil
		})
		extras[[2]int{k, i}] = extra{result(tail, err, 0), result(mbit, err, 0)}
		return result(mid, err, 0)
	})
	e95, eg := map[[2]int]fieldlab.Run{}, map[[2]int]fieldlab.Run{}
	for key, e := range extras {
		e95[key], eg[key] = e.p95, e.good
	}
	copyRuns(&p50, &p95, e95)
	copyRuns(&p50, &good, eg)
	for _, c := range []*fieldlab.Cell{&p50, &p95, &good} {
		c.Finish()
		judge(c, path)
	}
	return []fieldlab.Cell{p50, p95, good}
}
