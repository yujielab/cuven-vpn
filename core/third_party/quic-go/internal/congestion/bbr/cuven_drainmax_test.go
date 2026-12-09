package bbr

import (
	"testing"
	"time"
)

// TestDrainMaxRounds (Cuven: patch 47): SetDrainMaxRounds(n) holds drain-to-target's low gain for at most n
// gain-cycle phases past the drain phase while the bytes in flight stay above the BDP, then returns to gain 1;
// 0 holds it as patch 36 does, until the next probe; the count restarts with every cycle.
func TestDrainMaxRounds(t *testing.T) {
	for _, n := range []int{0, 1, 2} {
		b, clock := probeRttSender(t)
		b.SetDrainToTarget(true)
		b.SetDrainMaxRounds(n)
		bdp := b.getTargetCongestionWindow(1)
		for cycle := range 2 {
			b.cycleCurrentOffset, b.pacingGain, b.lastCycleStart = 1, pacingGain[1], clock.now
			b.bytesInFlight = 2 * bdp
			held := 0
			for range 6 { // the six gain-1 phases of the cycle, the bytes in flight never down to the BDP
				clock.now = clock.now.Add(81 * time.Millisecond)
				b.updateGainCyclePhase(clock.now, 2*bdp, false)
				if b.pacingGain < 1 {
					held++
				}
			}
			want := 6
			if n > 0 {
				want = n
			}
			if held != want {
				t.Fatalf("drainmax %d, cycle %d: low gain held for %d phases, want %d", n, cycle, held, want)
			}
		}
	}
}
