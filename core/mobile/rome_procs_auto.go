package mobile

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/idletick"
)

// Experiment procs=auto (R21 efficiency-3): procs=1's saving at low rates without its ceiling at high ones.
//
// One P is cheaper per GB while the client has spare CPU (procs above; rome-cpu.md), and it is also all the Go code
// can use, so a transfer that needs more than a core is held back. The governor runs the Rome backend on one P and
// reads the process's CPU time once a second: at 0.8 of a core or more for 2 s it restores the P count from before
// (promote), and at 0.4 or less for 10 s it goes back to one (demote). No two changes are closer than
// procsAutoDwell, so a load that sits on a threshold costs at most one GOMAXPROCS call (a brief stop-the-world) per
// dwell. The thresholds leave a gap: a load that promotes at 0.8 of a core on one P uses more than that on several,
// far above 0.4.
//
// It does not sample an idle tunnel: on one P, a second without a packet from the device parks the sampler with no
// timer, and the next packet (Engine.writeFrom, one atomic load per batch) starts it again with a fresh baseline.
// While promoted it keeps sampling until the demotion, at most about 10 s after the traffic stops.
//
// Off by default, like procs=N, which still decides when it is named. Nothing changes on the wire; packet timing
// follows the scheduler as it does under procs=N. Unit tests only (injected clock and CPU meter): no lab or device
// measurement of the governor exists, and the thresholds are the plan's, not tuned.
const (
	procsAutoValue   = "auto"
	procsAutoPeriod  = time.Second
	procsAutoPromote = 0.8 // cores
	procsAutoDemote  = 0.4
	procsAutoHot     = 2 * time.Second
	procsAutoCool    = 10 * time.Second
	procsAutoDwell   = 5 * time.Second
)

// procsGovernor is the governor's state machine: step is called with the time and the process's CPU time, and
// calls set when the P count changes. Not safe for concurrent use (one sampler owns it).
type procsGovernor struct {
	high int       // the P count to promote to (the value from before the governor)
	set  func(int) // runtime.GOMAXPROCS

	level     int // 1 or high
	changed   time.Time
	last      time.Time
	lastCPU   time.Duration
	hot, cool time.Duration // how long the usage has been at or over the promote mark, at or under the demote mark
	primed    bool
}

// start puts the process on one P.
func (g *procsGovernor) start(now time.Time) {
	g.level, g.changed, g.primed = 1, now, false
	g.set(1)
}

// resume forgets the baseline: the next step only takes one (after the sampler was parked).
func (g *procsGovernor) resume() { g.primed, g.hot, g.cool = false, 0, 0 }

// step takes one sample. It reports the P count now.
func (g *procsGovernor) step(now time.Time, cpu time.Duration) int {
	if !g.primed {
		g.last, g.lastCPU, g.primed = now, cpu, true
		return g.level
	}
	elapsed := now.Sub(g.last)
	if elapsed <= 0 {
		return g.level
	}
	cores := float64(cpu-g.lastCPU) / float64(elapsed)
	g.last, g.lastCPU = now, cpu
	switch {
	case cores >= procsAutoPromote:
		g.hot, g.cool = g.hot+elapsed, 0
	case cores <= procsAutoDemote:
		g.hot, g.cool = 0, g.cool+elapsed
	default:
		g.hot, g.cool = 0, 0
	}
	if now.Sub(g.changed) < procsAutoDwell {
		return g.level
	}
	switch {
	case g.level == 1 && g.hot >= procsAutoHot:
		g.level = g.high
	case g.level != 1 && g.cool >= procsAutoCool:
		g.level = 1
	default:
		return g.level
	}
	g.changed, g.hot, g.cool = now, 0, 0
	g.set(g.level)
	return g.level
}

// procsRunner runs a governor on a timer that an idle tunnel does not hold.
type procsRunner struct {
	gov    procsGovernor
	noted  atomic.Bool // a packet left the device since the last look
	parked atomic.Bool
	wake   chan struct{}
	done   chan struct{}
	exited chan struct{}
	fires  atomic.Uint64
}

// procsAuto is the running governor, for procsNote.
var procsAuto atomic.Pointer[procsRunner]

// The sampler's period, clock and CPU meter; tests replace them.
var (
	procsAutoEvery = procsAutoPeriod
	procsAutoNow   = time.Now
	procsAutoCPU   = processCPU
)

// procsNote tells the governor that packets left the device. It costs one atomic load when no governor runs.
func procsNote() {
	r := procsAuto.Load()
	if r == nil {
		return
	}
	if !r.noted.Load() {
		r.noted.Store(true)
	}
	if r.parked.Load() {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

// startProcsRunner starts the governor between one P and high.
func startProcsRunner(high int) *procsRunner {
	r := &procsRunner{wake: make(chan struct{}, 1), done: make(chan struct{}), exited: make(chan struct{})}
	r.gov = procsGovernor{high: high, set: func(n int) { runtime.GOMAXPROCS(n) }}
	r.gov.start(procsAutoNow())
	procsAuto.Store(r)
	go func() {
		defer close(r.exited)
		idletick.Run(r.done, procsAutoEvery, idletick.Options{
			// Idle on one P only: promoted, the sampler runs on to the demotion.
			Idle:  func() bool { return r.gov.level == 1 && !r.noted.Swap(false) },
			Wait:  r.wait,
			Fires: &r.fires,
		}, func(now time.Time) bool {
			r.gov.step(procsAutoNow(), procsAutoCPU())
			return true
		})
	}()
	return r
}

// wait parks the sampler until a packet is noted; false when the runner stopped.
func (r *procsRunner) wait(done <-chan struct{}) bool {
	r.parked.Store(true)
	defer r.parked.Store(false)
	if !r.noted.Swap(false) { // a packet noted before parked was set is not lost
		select {
		case <-r.wake:
		case <-done:
			return false
		}
	}
	r.noted.Store(false)
	r.gov.resume()
	r.gov.step(procsAutoNow(), procsAutoCPU()) // the baseline: the first period after the park is measured whole
	return true
}

// stop ends the sampler and waits for it: no GOMAXPROCS call of its follows.
func (r *procsRunner) stop() {
	procsAuto.CompareAndSwap(r, nil)
	close(r.done)
	<-r.exited
}

// procsAutoAcquire runs the governor for one Rome backend; the returned release undoes it (idempotent). The value
// from before the first holder comes back once the last one releases. A process already on one P has no governor.
func procsAutoAcquire() (release func()) {
	romeProcs.mu.Lock()
	if romeProcs.users == 0 {
		romeProcs.prev = runtime.GOMAXPROCS(0)
		if romeProcs.prev > 1 {
			romeProcs.auto = startProcsRunner(romeProcs.prev)
		}
	}
	romeProcs.users++
	romeProcs.mu.Unlock()
	return procsReleaser()
}

// procsReleaser returns one holder's release.
func procsReleaser() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			romeProcs.mu.Lock()
			defer romeProcs.mu.Unlock()
			if romeProcs.users--; romeProcs.users == 0 {
				if romeProcs.auto != nil {
					romeProcs.auto.stop()
					romeProcs.auto = nil
				}
				runtime.GOMAXPROCS(romeProcs.prev)
			}
		})
	}
}
