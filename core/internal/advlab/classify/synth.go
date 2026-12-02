//go:build advlab

package classify

import (
	"fmt"
	"math"
	"math/rand/v2"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Synthetic traffic models for the oracle of the oracle (DESIGN14 P0): two disjoint sets of one model must be
// indistinguishable (AUC near 0.5) and two different models must be told apart (AUC near 1), or the classifiers or
// the evaluation are broken. They are models, labelled SourceSynthetic, never claimed to look like real traffic.

// Model names.
const (
	SynthBrowse = "synthetic-browse" // page loads: a request, a burst of responses, think time
	SynthBulk   = "synthetic-bulk"   // a download: full-size packets down, acknowledgements up
	SynthTunnel = "synthetic-tunnel" // a padded tunnel: bucketed sizes and a 25 s keepalive cadence
)

// Synthesize makes n traces of a model, seeded.
func Synthesize(model string, n int, seed uint64) []*trace.Trace {
	rng := rand.New(rand.NewPCG(seed, seed^0xa0761d6478bd642f))
	out := make([]*trace.Trace, n)
	for i := range n {
		t := &trace.Trace{Meta: trace.Meta{Name: fmt.Sprintf("%s/%04d", model, i), Label: model,
			Source: trace.SourceSynthetic, Seed: seed}}
		var now time.Duration
		add := func(dir trace.Dir, size int) {
			t.Records = append(t.Records, trace.Record{T: now, Dir: dir, Size: min(max(size, 1), 1500),
				Class: trace.ClassQUICShort})
		}
		switch model {
		case SynthBrowse:
			for range 3 + rng.IntN(6) {
				add(trace.Up, 300+rng.IntN(900))
				now += time.Duration(20+rng.IntN(80)) * time.Millisecond
				for range 2 + rng.IntN(40) {
					add(trace.Down, 200+rng.IntN(1300))
					now += time.Duration(rng.IntN(3000)) * time.Microsecond
				}
				now += time.Duration(200+rng.IntN(3000)) * time.Millisecond
			}
		case SynthBulk:
			for k := range 200 + rng.IntN(300) {
				add(trace.Down, 1350+rng.IntN(100))
				if k%2 == 1 {
					add(trace.Up, 40+rng.IntN(20))
				}
				now += time.Duration(100+rng.IntN(400)) * time.Microsecond
			}
		case SynthTunnel:
			buckets := []int{128, 256, 512, 1024, 1452}
			for k := range 60 + rng.IntN(60) {
				size := buckets[rng.IntN(len(buckets))]
				dir := trace.Down
				if rng.IntN(3) == 0 {
					dir = trace.Up
				}
				add(dir, size)
				now += time.Duration(math.Abs(rng.NormFloat64())*50) * time.Millisecond
				if k%20 == 19 {
					now += 25 * time.Second
					add(trace.Up, 128)
				}
			}
		default:
			panic("classify: unknown synthetic model " + model)
		}
		out[i] = t
	}
	return out
}
