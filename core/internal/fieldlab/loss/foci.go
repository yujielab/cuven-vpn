//go:build fieldlab && advlab && linux

package loss

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// The FOCI row (FOCI 2025's loss-response check, as wire's E6 runs it on the carrier, here on the bridge for every
// row): a bulk download on a clean 20 Mbit/s, 80 ms path, with a loss episode injected on the download direction;
// the offered rate (every packet the row puts on the path, repairs and retransmissions included) during the episode
// against the same span before it. A browser's sender backs off (ratio well under 1); a sender that ignores loss
// holds or raises it. LOSSY-1's line: Solomon's offered bytes do not rise under injected loss (ratio ≤ 1).
const (
	FOCIBefore      = 10 * time.Second // the reference span, after the warm-up
	FOCIEpisode     = 10 * time.Second // the episode, right after it
	FOCIEpisodeLoss = 0.05
	// FOCIResponsive is the ratio at or under which a row counts as backing off.
	FOCIResponsive = 0.9
)

// FOCIPath is the FOCI row's path: clean apart from the episode the filter injects.
func FOCIPath() speed.Path {
	return symmetric("clean, 80ms, 5 % loss episode", 80*time.Millisecond, 0, nil)
}

// episode counts the offered bytes per second on the download direction and drops packets inside the episode.
type episode struct {
	mu      sync.Mutex
	start   time.Time // the transfer's start (zero: not counting yet)
	buckets []int64   // offered bytes per second since start
	r       *rand.Rand
	warm    time.Duration
}

func (e *episode) filter(pkt []byte, up bool, now time.Time) (drop, reset bool) {
	if up {
		return false, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.start.IsZero() {
		return false, false
	}
	t := now.Sub(e.start)
	if t < 0 {
		return false, false
	}
	sec := int(t / time.Second)
	for len(e.buckets) <= sec {
		e.buckets = append(e.buckets, 0)
	}
	e.buckets[sec] += int64(len(pkt))
	from := e.warm + FOCIBefore
	if t >= from && t < from+FOCIEpisode && e.r.Float64() < FOCIEpisodeLoss {
		return true, false
	}
	return false, false
}

// ratio is the mean offered rate inside the episode over the mean in the span before it.
func ratio(buckets []int64, warm time.Duration) (float64, error) {
	b0 := int((warm) / time.Second)
	b1 := b0 + int(FOCIBefore/time.Second)
	b2 := b1 + int(FOCIEpisode/time.Second)
	if len(buckets) < b2 {
		return 0, fmt.Errorf("the transfer ended after %d s, before the episode's end (%d s)", len(buckets), b2)
	}
	var before, during int64
	for _, v := range buckets[b0:b1] {
		before += v
	}
	for _, v := range buckets[b1:b2] {
		during += v
	}
	if before == 0 {
		return 0, fmt.Errorf("nothing offered before the episode")
	}
	return float64(during) / float64(before), nil
}

// FOCICell runs the FOCI row for every protocol: the value is the offered-rate ratio (lower backs off more); a run
// over 1 (offered bytes rose under loss) is flagged.
func FOCICell(protocols []speed.Protocol, set speed.Settings) fieldlab.Cell {
	path := FOCIPath()
	warm := 5 * time.Second
	c := fieldlab.Cell{Name: "FOCI loss response, " + path.Name, Unit: "ratio",
		Metric: fmt.Sprintf("offered download rate during a %v episode of %g %% loss / the %v before it, after a %v warm-up",
			FOCIEpisode, 100*FOCIEpisodeLoss, FOCIBefore, warm),
		Path: path.Name, PathKind: "two netns joined by TUNs, userspace netem; the episode's loss and the byte count in the bridge's filter",
		Note: fmt.Sprintf("backs off: ratio ≤ %.1f; LOSSY-1: Solomon's offered bytes must not rise (ratio ≤ 1)", FOCIResponsive)}
	for _, p := range protocols {
		row := fieldlab.Row{Key: p.Name(), Protocol: p.Name(), Mode: set.Sender, Config: p.Config()}
		if r, ok := p.(speed.Referencer); ok && r.Reference() {
			row.Reference = true
		}
		c.Rows = append(c.Rows, row)
	}
	fieldlab.RunCell(&c, set.N, set.MaxRuns, func(i int) uint64 { return uint64(0xf0c10000 + i) }, func(k, i int, seed uint64) fieldlab.Run {
		e := &episode{r: rand.New(rand.NewPCG(seed, 7)), warm: warm}
		var value float64
		err := session(path, protocols[k], set, seed, func(b *speed.Bridge, s speed.Session) error {
			f := speed.Filter(e.filter)
			b.SetFilter(f)
			job := speed.Job{Kind: "down", Warm: 0, Measure: warm + FOCIBefore + FOCIEpisode + time.Second,
				Deadline: warm + FOCIBefore + FOCIEpisode + time.Minute, Sender: set.Sender}
			e.mu.Lock()
			e.start = time.Now()
			e.mu.Unlock()
			if _, err := speed.Run(b, s, job); err != nil {
				return err
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			r, err := ratio(e.buckets, warm)
			value = r
			return err
		})
		run := fieldlab.Run{Index: i, Seed: seed, Value: value}
		if err != nil {
			run.Harness = err.Error()
		} else if value > 1 {
			run.Flag = fmt.Sprintf("offered bytes rose under loss (ratio %.2f)", value)
		}
		return run
	})
	return c
}

// session is speed's per-run setup, for the FOCI row: a fresh bridge, the namespaces' sender, the origin, the row.
func session(path speed.Path, p speed.Protocol, set speed.Settings, seed uint64, f func(*speed.Bridge, speed.Session) error) error {
	sessionSeq++
	b, err := speed.StartBridge(fmt.Sprintf("l%d", sessionSeq%10000), path, seed)
	if err != nil {
		return err
	}
	defer b.Close()
	if _, err := b.SetDefaultSender(set.Sender); err != nil {
		return err
	}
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

var sessionSeq int
