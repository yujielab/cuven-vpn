package wg

import (
	"math/rand/v2"
	"testing"
)

// feed gives w one tick with these packets in the tick.
func feedWarm(w *warmSup, ac *activeCarrier, total *carrierStats, sent, lost, rcvd, missing uint64) (bad, risk bool) {
	total.packetsSent += sent
	total.packetsLost += lost
	total.packetsReceived += rcvd
	total.packetsMissing += missing
	return w.observe(ac, *total)
}

func TestWarmObserveLossStorm(t *testing.T) {
	var w warmSup
	ac := &activeCarrier{}
	var total carrierStats
	feedWarm(&w, ac, &total, 0, 0, 0, 0) // the first tick only takes the base
	for i := range 20 {
		if bad, risk := feedWarm(&w, ac, &total, 10, 0, 170, 0); bad || risk {
			t.Fatalf("clean tick %d: bad %v, risk %v", i, bad, risk)
		}
	}
	// The path from the relay starts losing 30 %: risk first, then bad, within the 600 ms window.
	ticks := 0
	for ; ticks < warmSlots+1; ticks++ {
		if bad, _ := feedWarm(&w, ac, &total, 10, 0, 70, 30); bad {
			break
		}
	}
	if ticks >= warmSlots {
		t.Fatalf("a 30 %% loss storm was not bad within %d ticks", warmSlots)
	}
	// And on the way to the relay (an upload).
	w.resetSamples()
	total = carrierStats{}
	feedWarm(&w, ac, &total, 0, 0, 0, 0)
	bad := false
	for range warmSlots {
		bad, _ = feedWarm(&w, ac, &total, 100, 30, 10, 0)
	}
	if !bad {
		t.Fatal("a 30 % upload loss storm was not bad after a full window")
	}
}

func TestWarmObserveCollapse(t *testing.T) {
	var w warmSup
	ac := &activeCarrier{}
	var total carrierStats
	feedWarm(&w, ac, &total, 0, 0, 0, 0)
	// A sender that loss already slowed: 3 packets a tick, one in three lost. Too few for the storm rule; the
	// collapse rule needs two lossy windows in a row.
	at := -1
	for i := range 3 * warmSlots {
		if bad, _ := feedWarm(&w, ac, &total, 3, 1, 3, 0); bad && at < 0 {
			at = i
		}
	}
	if at < warmSlots || at > 2*warmSlots {
		t.Fatalf("the collapse rule fired at tick %d, want within (%d, %d]", at, warmSlots, 2*warmSlots)
	}
}

// A burst a congestion controller's overshoot loses (one tick of heavy loss in clean traffic) and steady random
// loss of up to 10 % never trigger the move.
func TestWarmObserveKeepsHealthyPaths(t *testing.T) {
	ac := &activeCarrier{}
	t.Run("burst", func(t *testing.T) {
		var w warmSup
		var total carrierStats
		feedWarm(&w, ac, &total, 0, 0, 0, 0)
		for i := range 100 {
			missing := uint64(0)
			if i%20 == 10 {
				missing = 85 // half of one tick's packets
			}
			if bad, _ := feedWarm(&w, ac, &total, 10, 0, 170-missing, missing); bad {
				t.Fatalf("an overshoot burst was bad at tick %d", i)
			}
		}
	})
	for _, c := range []struct {
		name    string
		loss    float64
		perTick int
	}{{"1% at 20 Mbit/s", 0.01, 170}, {"3% at 20 Mbit/s", 0.03, 170}, {"10% at 20 Mbit/s", 0.10, 170}, {"3% at a trickle", 0.03, 3}} {
		t.Run(c.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(1, 2))
			var w warmSup
			var total carrierStats
			feedWarm(&w, ac, &total, 0, 0, 0, 0)
			for i := range 6000 { // ten minutes of ticks
				var missing uint64
				for range c.perTick {
					if rng.Float64() < c.loss {
						missing++
					}
				}
				if bad, _ := feedWarm(&w, ac, &total, 10, 0, uint64(c.perTick)-missing, missing); bad {
					t.Fatalf("steady %s loss was bad at tick %d", c.name, i)
				}
			}
		})
	}
}

// Another carrier's counters never mix into the window.
func TestWarmObserveNewCarrierStartsOver(t *testing.T) {
	var w warmSup
	a, b := &activeCarrier{}, &activeCarrier{}
	var total carrierStats
	feedWarm(&w, a, &total, 0, 0, 0, 0)
	for range warmSlots {
		feedWarm(&w, a, &total, 100, 40, 100, 40)
	}
	fresh := carrierStats{packetsSent: 5, packetsReceived: 5}
	if bad, risk := w.observe(b, fresh); bad || risk {
		t.Fatal("a new carrier inherited the old one's loss")
	}
	fresh.packetsSent += 10
	fresh.packetsReceived += 100
	if bad, risk := w.observe(b, fresh); bad || risk {
		t.Fatal("a new carrier's first clean tick was bad")
	}
}
