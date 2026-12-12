package wg

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func gateAlts(n int) []netip.AddrPort {
	var out []netip.AddrPort
	for i := range n {
		out = append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)}), 443))
	}
	return out
}

func gateOpened(g *altGate) bool {
	select {
	case <-g.open:
		return true
	default:
		return false
	}
}

// TestAltGateNeedsRealPrimaryFailure pins M7's first fix: the suspicion window alone (a slow race, a slow first
// connect) never opens the gate; it opens once a primary dial in the race fails, or at once when a carrier on the
// primary failed before the race. Every primary failing still opens it as before.
func TestAltGateNeedsRealPrimaryFailure(t *testing.T) {
	take := func() bool { return true }
	alts := gateAlts(2)

	g := newAltGate(2, alts, false, take)
	g.suspicionPassed()
	if gateOpened(g) {
		t.Fatal("the suspicion window opened the gate with no failure on the primary")
	}
	g.primaryFailed(errRelayClosed)
	if !gateOpened(g) {
		t.Fatal("a primary failure after the window did not open the gate")
	}

	g = newAltGate(2, alts, true, take)
	g.suspicionPassed()
	if !gateOpened(g) {
		t.Fatal("the window did not open the gate after a carrier on the primary failed")
	}

	g = newAltGate(2, alts, false, take)
	g.primaryFailed(errRelayClosed)
	if gateOpened(g) {
		t.Fatal("one of two primaries failing opened the gate before the window")
	}
	g.primaryFailed(errRelayClosed)
	if !gateOpened(g) {
		t.Fatal("every primary failing did not open the gate")
	}
}

// TestAltGateNoBurst pins M7's second fix: once the gate opens, the alternates dial one at a time, at least the
// shortest jittered altStagger apart, in an order that changes from race to race; a failed alternate hands its turn
// on at once.
func TestAltGateNoBurst(t *testing.T) {
	// Measure the gate's intervals without charging a worker for time
	// the host scheduler took to run it after a timer fired.
	synctest.Test(t, checkAltGateNoBurst)
}

func checkAltGateNoBurst(t *testing.T) {
	alts := gateAlts(maxAlternates)
	firsts := map[netip.AddrPort]int{}
	for range 12 {
		g := newAltGate(1, alts, true, func() bool { return true })
		var mu sync.Mutex
		var order []netip.AddrPort
		var at []time.Time
		var wg sync.WaitGroup
		for _, a := range alts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if g.wait(context.Background(), a) {
					mu.Lock()
					order, at = append(order, a), append(at, time.Now())
					mu.Unlock()
				}
			}()
		}
		start := time.Now()
		g.openNow()
		wg.Wait()
		g.stop()
		if len(order) != len(alts) {
			t.Fatalf("%d of %d alternates dialed", len(order), len(alts))
		}
		if d := at[0].Sub(start); d > altStagger/2 {
			t.Fatalf("the first alternate waited %v after the gate opened", d)
		}
		for i := 1; i < len(at); i++ {
			if gap := at[i].Sub(at[i-1]); gap < altStagger*3/4-5*time.Millisecond {
				t.Fatalf("alternates %d and %d dialed %v apart: a burst", i-1, i, gap)
			}
		}
		firsts[order[0]]++
	}
	if len(firsts) < 2 {
		t.Fatalf("the same alternate went first in every race: %v", firsts)
	}

	// A failed alternate hands its turn on at once.
	g := newAltGate(1, alts[:2], true, func() bool { return true })
	g.openNow()
	defer g.stop()
	var first netip.AddrPort
	for _, a := range alts[:2] {
		if g.rank[a] == 0 {
			first = a
		}
	}
	second := alts[0]
	if second == first {
		second = alts[1]
	}
	if !g.wait(context.Background(), first) {
		t.Fatal("the first turn was held")
	}
	g.alternateFailed(first)
	ctx, cancel := context.WithTimeout(context.Background(), altStagger/4)
	defer cancel()
	if !g.wait(ctx, second) {
		t.Fatal("the next alternate waited out its stagger after the one before failed")
	}
}

// TestAltGateHeldWindow: a gate whose probe window is taken releases no alternate.
func TestAltGateHeldWindow(t *testing.T) {
	alts := gateAlts(2)
	g := newAltGate(1, alts, true, func() bool { return false })
	g.openNow()
	defer g.stop()
	for _, a := range alts {
		if g.wait(context.Background(), a) {
			t.Fatalf("alternate %v dialed outside its probe window", a)
		}
	}
}

// The address race can start a lower-ranked worker before the first one.
// Delays before the first dial must not consume the following dial's stagger.
func TestAltGateLateFirstDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		alts := gateAlts(2)
		g := newAltGate(1, alts, true, func() bool { return true })
		defer g.stop()
		first, second := alts[0], alts[1]
		if g.rank[first] != 0 {
			first, second = second, first
		}
		g.openNow()
		next := make(chan time.Time, 1)
		go func() {
			if g.wait(t.Context(), second) {
				next <- time.Now()
			}
		}()
		time.Sleep(2 * altStagger)
		if !g.wait(t.Context(), first) {
			t.Fatal("first dial held")
		}
		start := time.Now()
		select {
		case at := <-next:
			if gap := at.Sub(start); gap < altStagger*3/4 {
				t.Fatalf("next dial started %v after the first", gap)
			}
		case <-time.After(2 * altStagger):
			t.Fatal("second dial never released")
		}
	})
}
