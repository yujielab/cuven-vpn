package mobile

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// govHarness drives a governor with an injected clock and CPU meter: run advances both by whole seconds at a load
// given in cores.
type govHarness struct {
	g    procsGovernor
	now  time.Time
	cpu  time.Duration
	sets []int
}

func newGovHarness(high int) *govHarness {
	h := &govHarness{now: time.Unix(1_000, 0)}
	h.g = procsGovernor{high: high, set: func(n int) { h.sets = append(h.sets, n) }}
	h.g.start(h.now)
	h.g.step(h.now, h.cpu) // the baseline
	return h
}

func (h *govHarness) run(seconds int, cores float64) int {
	level := h.g.level
	for range seconds {
		h.now = h.now.Add(time.Second)
		h.cpu += time.Duration(cores * float64(time.Second))
		level = h.g.step(h.now, h.cpu)
	}
	return level
}

// R21 efficiency-3: the governor starts on one P, promotes after 2 s at 0.8 of a core or more, demotes after 10 s
// at 0.4 or less, and never changes twice within the dwell.
func TestProcsGovernor(t *testing.T) {
	h := newGovHarness(4)
	if len(h.sets) != 1 || h.sets[0] != 1 {
		t.Fatalf("start set %v, want one P", h.sets)
	}
	h.run(10, 0.3) // past the dwell, cool
	if got := h.run(60, 0.79); got != 1 {
		t.Fatalf("0.79 of a core promoted to %d", got)
	}
	if got := h.run(1, 0.8); got != 1 {
		t.Fatalf("1 s at 0.8 promoted to %d", got)
	}
	if got := h.run(1, 0.5); got != 1 { // the hot time starts over
		t.Fatalf("promoted to %d", got)
	}
	if got := h.run(1, 0.9); got != 1 {
		t.Fatalf("1 s hot after a break promoted to %d", got)
	}
	if got := h.run(1, 0.9); got != 4 {
		t.Fatalf("2 s at 0.9: %d Ps, want 4", got)
	}
	promoted := h.now

	// Promoted: 9 s cool is not enough, a busier second starts the count over, 10 s cool demotes.
	if got := h.run(9, 0.4); got != 4 {
		t.Fatalf("9 s at 0.4 demoted to %d", got)
	}
	if got := h.run(1, 0.41); got != 4 {
		t.Fatalf("demoted to %d", got)
	}
	if got := h.run(9, 0.1); got != 4 {
		t.Fatalf("9 s cool after a break demoted to %d", got)
	}
	if got := h.run(1, 0.1); got != 1 {
		t.Fatalf("10 s at 0.1: %d Ps, want 1", got)
	}
	if h.now.Sub(promoted) < procsAutoCool {
		t.Fatal("demoted sooner than the cool time after the promotion")
	}
	if want := []int{1, 4, 1}; len(h.sets) != 3 || h.sets[1] != 4 || h.sets[2] != 1 {
		t.Fatalf("GOMAXPROCS calls %v, want %v", h.sets, want)
	}

	// The dwell: hot at once after the demotion, the promotion waits for procsAutoDwell.
	demoted := h.now
	for h.g.level == 1 {
		h.run(1, 1.0)
		if h.now.Sub(demoted) > time.Minute {
			t.Fatal("never promoted again")
		}
	}
	if got := h.now.Sub(demoted); got != procsAutoDwell {
		t.Fatalf("promoted %v after the demotion, want the dwell %v", got, procsAutoDwell)
	}
}

// A load that alternates across both thresholds changes the P count at most once per dwell.
func TestProcsGovernorDwellBound(t *testing.T) {
	h := newGovHarness(2)
	const seconds = 600
	for i := 0; i < seconds; i += 12 {
		h.run(2, 1.0)
		h.run(10, 0.0)
	}
	if got, bound := len(h.sets)-1, seconds/int(procsAutoDwell/time.Second); got > bound {
		t.Fatalf("%d changes in %d s, more than one per dwell (%d)", got, seconds, bound)
	}
	for _, n := range h.sets {
		if n != 1 && n != 2 {
			t.Fatalf("GOMAXPROCS(%d): outside one P and the prior value", n)
		}
	}
}

// After a park the CPU time spent meanwhile is not a sample: the first step only takes a baseline.
func TestProcsGovernorResume(t *testing.T) {
	h := newGovHarness(4)
	h.run(10, 0.1)
	h.now = h.now.Add(time.Hour) // parked
	h.cpu += 59 * time.Minute    // whatever the process did meanwhile
	h.g.resume()
	if got := h.g.step(h.now, h.cpu); got != 1 {
		t.Fatalf("the park's CPU time promoted to %d", got)
	}
	if got := h.run(1, 0.9); got != 1 {
		t.Fatalf("1 s hot after the park promoted to %d", got)
	}
	if got := h.run(1, 0.9); got != 4 {
		t.Fatalf("2 s hot after the park: %d Ps, want 4", got)
	}
}

// The runner, in virtual time (synctest) with the sampler's real period and timer: procs=auto puts the process on
// one P and holds no timer until a packet is noted; with traffic and a busy meter it promotes to the prior value
// after exactly the hot time; once the traffic stops it samples on to the demotion and then parks; the last release
// restores the prior value. procs=N decides over the governor. Nothing here waits on the wall clock.
func TestRomeProcsAuto(t *testing.T) {
	before := runtime.GOMAXPROCS(0)
	if before < 2 {
		before = 4
		runtime.GOMAXPROCS(before)
	}
	oldNow, oldCPU := procsAutoNow, procsAutoCPU
	// Whatever happens below, no holder and no governor outlive the test, and GOMAXPROCS is as it was.
	var releases []func()
	hold := func() func() {
		r := romeProcsAcquire()
		releases = append(releases, r)
		return r
	}
	defer func() {
		for _, r := range releases {
			r() // idempotent
		}
		exp.Set("")
		procsAutoNow, procsAutoCPU = oldNow, oldCPU
		runtime.GOMAXPROCS(before)
	}()

	synctest.Test(t, func(t *testing.T) {
		defer func() { // a Fatal leaves the bubble only after the governor's goroutine has ended
			for _, r := range releases {
				r()
			}
		}()
		// The injected CPU meter: the process burns load cores of the bubble's virtual time.
		var mu sync.Mutex
		var burned time.Duration
		var load float64
		since := time.Now()
		meter := func() time.Duration {
			now := time.Now()
			burned += time.Duration(load * float64(now.Sub(since)))
			since = now
			return burned
		}
		setLoad := func(cores float64) {
			mu.Lock()
			meter()
			load = cores
			mu.Unlock()
		}
		procsAutoNow = time.Now
		procsAutoCPU = func() time.Duration {
			mu.Lock()
			defer mu.Unlock()
			return meter()
		}
		// Traffic: a packet every 400 ms while on, so every one-second sample has seen one.
		var traffic atomic.Bool
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(400 * time.Millisecond):
					if traffic.Load() {
						procsNote()
					}
				}
			}
		}()

		exp.Set("procs=auto")
		first := hold()
		second := hold()
		if got := runtime.GOMAXPROCS(0); got != 1 {
			t.Fatalf("procs=auto: GOMAXPROCS %d, want 1", got)
		}
		r := procsAuto.Load()
		if r == nil {
			t.Fatal("no governor runs")
		}
		// Idle for an hour, the meter busy with something else: no timer fires and no promotion.
		setLoad(1)
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := r.fires.Load(); got != 0 {
			t.Fatalf("%d timer fires on a tunnel that carried nothing", got)
		}
		if got := runtime.GOMAXPROCS(0); got != 1 {
			t.Fatalf("promoted to %d without a packet", got)
		}

		// Traffic at a full core. The first packet (400 ms in) takes the baseline; the samples 1 s and 2 s later
		// make the hot time, and the dwell since the start is long past.
		traffic.Store(true)
		time.Sleep(400*time.Millisecond + procsAutoHot - time.Millisecond)
		synctest.Wait()
		if got := runtime.GOMAXPROCS(0); got != 1 {
			t.Fatalf("promoted to %d before %v at a full core", got, procsAutoHot)
		}
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		if got := runtime.GOMAXPROCS(0); got != before {
			t.Fatalf("%v at a full core: GOMAXPROCS %d, want %d (fires %d)", procsAutoHot, got, before, r.fires.Load())
		}
		if got := r.fires.Load(); got != 2 {
			t.Fatalf("%d timer fires to the promotion, want 2", got)
		}

		// The traffic stops and the process cools, 1 ms after the promoting sample: the sampler runs on, with no
		// packet, to the demotion at the tenth cool sample (the cool time after the promoting one), and then parks.
		traffic.Store(false)
		setLoad(0)
		time.Sleep(procsAutoCool - 2*time.Millisecond)
		synctest.Wait()
		if got := runtime.GOMAXPROCS(0); got != before {
			t.Fatalf("demoted to %d before %v cool", got, procsAutoCool)
		}
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		if got := runtime.GOMAXPROCS(0); got != 1 {
			t.Fatalf("%v cool: GOMAXPROCS %d, want 1", procsAutoCool, got)
		}
		time.Sleep(2 * procsAutoPeriod) // the tick under way
		synctest.Wait()
		parkedAt := r.fires.Load()
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := r.fires.Load() - parkedAt; got != 0 {
			t.Fatalf("%d timer fires after the demotion with no traffic", got)
		}

		first()
		first() // idempotent
		if procsAuto.Load() == nil || runtime.GOMAXPROCS(0) != 1 {
			t.Fatal("the governor stopped while a backend still runs")
		}
		second()
		if got := runtime.GOMAXPROCS(0); got != before || procsAuto.Load() != nil {
			t.Fatalf("after the last backend: GOMAXPROCS %d, want %d (governor %v)", got, before, procsAuto.Load() != nil)
		}
		procsNote() // no governor: nothing happens

		// procs=N decides: no governor, and one named beside a running governor ends it.
		exp.Set("procs=2")
		fixed := hold()
		if got := runtime.GOMAXPROCS(0); got != 2 || procsAuto.Load() != nil {
			t.Fatalf("procs=2: GOMAXPROCS %d, governor %v", got, procsAuto.Load() != nil)
		}
		fixed()
		exp.Set("procs=auto")
		auto := hold()
		exp.Set("procs=3")
		fixed = hold()
		if got := runtime.GOMAXPROCS(0); got != 3 || procsAuto.Load() != nil {
			t.Fatalf("procs=3 beside the governor: GOMAXPROCS %d, governor %v", got, procsAuto.Load() != nil)
		}
		auto()
		fixed()
		if got := runtime.GOMAXPROCS(0); got != before {
			t.Fatalf("after all: GOMAXPROCS %d, want %d", got, before)
		}
	})
}
