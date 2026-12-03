package wg

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

func TestRotationSchedule(t *testing.T) {
	// Lifetimes stay within their clamp and have the configured median.
	r := rand.New(rand.NewPCG(1, 2))
	var lifetimes []time.Duration
	for range 20001 {
		d := drawLifetime(r.NormFloat64)
		if d < rotationMin || d > rotationMax {
			t.Fatalf("lifetime %v outside [%v, %v]", d, rotationMin, rotationMax)
		}
		lifetimes = append(lifetimes, d)
	}
	sort.Slice(lifetimes, func(i, j int) bool { return lifetimes[i] < lifetimes[j] })
	if median := lifetimes[len(lifetimes)/2]; median < rotationMedian-20*time.Second || median > rotationMedian+20*time.Second {
		t.Fatalf("median lifetime %v, want about %v", median, rotationMedian)
	}
	// due: never before the deadline; in an idle gap at once; under load only after the grace and the load cap.
	start := time.Unix(1_800_000_000, 0)
	rot := rotation{rand: func() float64 { return 0 }}
	rot.schedule(start)
	deadline := start.Add(rotationMedian)
	busy := func(now time.Time) time.Time { return now.Add(-10 * time.Millisecond) }
	for name, c := range map[string]struct {
		now, lastSend time.Time
		last          time.Time
		want          bool
	}{
		"before, idle":              {deadline.Add(-time.Second), deadline.Add(-time.Minute), time.Time{}, false},
		"after, idle":               {deadline.Add(time.Second), deadline.Add(-time.Minute), time.Time{}, true},
		"after, busy":               {deadline.Add(time.Second), busy(deadline.Add(time.Second)), time.Time{}, false},
		"after grace, busy":         {deadline.Add(rotationGrace), busy(deadline.Add(rotationGrace)), time.Time{}, true},
		"after grace, busy, recent": {deadline.Add(rotationGrace), busy(deadline.Add(rotationGrace)), deadline.Add(-time.Minute), false},
	} {
		rot.last = c.last
		if got := rot.due(c.now, c.lastSend); got != c.want {
			t.Errorf("%s: due %v, want %v", name, got, c.want)
		}
	}
}

// TestRotateKeepsTheTunnel: a rotation installs a new connection of the same kind and the tunnel keeps carrying
// traffic (functional half of the oracle; TestPerfRotate measures goodput).
func TestRotateKeepsTheTunnel(t *testing.T) {
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		t.Run(carrier.String(), func(t *testing.T) {
			env := perfStart(t, perfPath{carrier: carrier, level: cover.Off})
			before := env.client.mgr.current.Load()
			if err := env.client.mgr.rotate(t.Context()); err != nil {
				t.Fatal(err)
			}
			after := env.client.mgr.current.Load()
			if after == before || after.conn.kind() != carrier {
				t.Fatalf("rotation installed %v (same: %v)", after.conn.kind(), after == before)
			}
			perfAlive(t, perfConnect(t, env))
		})
	}
}

// TestPerfRotate is D14-P6's oracle cell "rotate": a bulk download with a rotation every 30 s against none, on both
// carriers. Gate: goodput ≥ 97 % of no rotation over 60 s, no inner-TCP timeouts caused by swaps, no reordering.
// CUVEN_PERF=1 only.
func TestPerfRotate(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(60 * time.Second)
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		if !perfSelected("CUVEN_PERF_CARRIERS", perfPath{carrier: carrier}.name()) {
			continue
		}
		t.Run(perfPath{carrier: carrier}.name(), func(t *testing.T) {
			var goodput [2][]float64
			for run := range perfRuns() {
				for _, rotating := range []bool{run%2 == 1, run%2 == 0} {
					t.Run(fmt.Sprintf("run%d/rotate=%v", run, rotating), func(t *testing.T) {
						env := perfStart(t, perfSymmetric(carrier, cover.Off, 60*time.Millisecond, 0, 50_000_000, 100*time.Millisecond))
						link := perfConnect(t, env)
						stop := make(chan struct{})
						var rotations, failures int
						var wg sync.WaitGroup
						if rotating {
							wg.Go(func() {
								tick := time.NewTicker(30 * time.Second)
								defer tick.Stop()
								for {
									select {
									case <-stop:
										return
									case <-tick.C:
										if err := env.client.mgr.rotate(t.Context()); err != nil {
											failures++
										} else {
											rotations++
										}
									}
								}
							})
						}
						r := perfRunBulk(t, link, perfBulk{warm: 2 * time.Second, measure: measure})
						close(stop)
						wg.Wait()
						r["rotations"], r["rotation_failures"] = rotations, failures
						perfRecord(t, r)
						arm := map[bool]int{false: 0, true: 1}[rotating]
						goodput[arm] = append(goodput[arm], r["goodput_mbit"].(float64))
						t.Logf("rotate=%v goodput %.2f Mbit/s, rotations %d (%d failed), inner timeouts %v, late %v",
							rotating, r["goodput_mbit"], rotations, failures, r["tcp_timeouts"], r["inner_late_arrivals"])
					})
				}
			}
			g0, g1 := median(goodput[0]), median(goodput[1])
			t.Logf("ROTATE %s goodput %.2f → %.2f Mbit/s (%.1f %% of no rotation)", perfPath{carrier: carrier}.name(), g0, g1, 100*g1/g0)
		})
	}
}

// TestRotationThroughTheArbiter: a connection past its lifetime is rotated through the arbiter (recorded as
// remedyRotate, causeRotation), and refused in a minute that already holds a hop or three takeovers.
func TestRotationThroughTheArbiter(t *testing.T) {
	env := perfStart(t, perfPath{carrier: CarrierHTTPS3, level: cover.Strong})
	m := env.client.mgr
	network := m.currentHint().Key()
	setup := func() *supervisor {
		s := &supervisor{arbiter: newArbiter(), rot: rotationState{on: true}}
		t.Cleanup(func() { stopTimer(&s.rot.timer) })
		ac := m.current.Load()
		m.scheduleRotation(s, ac)
		// Past the lifetime and its grace: due whatever the load; the last carrier change outside switchDwell.
		s.rot.deadline = time.Now().Add(-rotationGrace - time.Second)
		m.changedAt.Store(time.Now().Add(-2 * m.health.switchDwell).UnixNano())
		return s
	}
	rotations := func(s *supervisor) int {
		return s.arbiter.count(time.Now(), time.Minute, func(e arbiterEvent) bool {
			return e.kind == remedyRotate && e.cause == causeRotation
		})
	}

	// A hop in the same minute: refused, nothing changes.
	s := setup()
	before := m.current.Load()
	s.arbiter.record(time.Now(), remedyHopPort, causeMeasured, network)
	m.rotationDue(t.Context(), s)
	if m.current.Load() != before || rotations(s) != 0 {
		t.Fatal("a rotation shared a minute with a hop")
	}

	// Three takeovers this minute: refused (the relay's damper).
	s = setup()
	for range arbiterTakeovers {
		s.arbiter.record(time.Now(), remedyReturn, causeForced, network)
	}
	m.rotationDue(t.Context(), s)
	if m.current.Load() != before || rotations(s) != 0 {
		t.Fatal("a rotation went past the takeover damper")
	}

	// A carrier change within switchDwell: waits, as the throttle remedies do.
	s = setup()
	m.changedAt.Store(time.Now().UnixNano())
	m.rotationDue(t.Context(), s)
	if m.current.Load() != before || rotations(s) != 0 {
		t.Fatal("a rotation within switchDwell of a carrier change")
	}

	// An upgrade's probation: waits.
	s = setup()
	s.healthyTimer = time.NewTimer(time.Hour)
	m.rotationDue(t.Context(), s)
	stopTimer(&s.healthyTimer)
	if m.current.Load() != before || rotations(s) != 0 {
		t.Fatal("a rotation during an upgrade's probation")
	}

	// A constrained path (Low Data Mode turns P6 off): waits.
	s = setup()
	unconstrained := m.currentHint()
	constrained := unconstrained
	constrained.Flags |= netpath.FlagConstrained
	m.hint.Store(&constrained)
	m.rotationDue(t.Context(), s)
	m.hint.Store(&unconstrained)
	if m.current.Load() != before || rotations(s) != 0 {
		t.Fatal("a rotation on a constrained path")
	}

	// A failed connect: no rotation, and the next try backs off.
	s = setup()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	m.rotationDue(cancelled, s)
	m.rotationDue(cancelled, s)
	if m.current.Load() != before || rotations(s) != 0 || s.rot.failures != 2 || s.rot.armed != rotationBackoff(2) {
		t.Fatalf("failed rotations: %d failures recorded, next try in %v", s.rot.failures, s.rot.armed)
	}
	failed := s // its admitted rotation, at the end, resets the failures

	// No usable path (offline, every connection looks idle): waits, nothing dialled.
	s = setup()
	online := m.currentHint()
	offline := online
	offline.Available = false
	known := m.hintKnown.Swap(true)
	m.hint.Store(&offline)
	m.rotationDue(t.Context(), s)
	m.hint.Store(&online)
	m.hintKnown.Store(known)
	if m.current.Load() != before || rotations(s) != 0 {
		t.Fatal("a rotation while offline")
	}

	// Admitted: rotated to the same kind and recorded.
	s = setup()
	m.rotationDue(t.Context(), s)
	after := m.current.Load()
	if after == before || after.conn.kind() != CarrierHTTPS3 || rotations(s) != 1 || s.rot.last.IsZero() {
		t.Fatalf("no rotation through the arbiter (same carrier %v, recorded %d)", after == before, rotations(s))
	}
	// The next lifetime starts for the new connection.
	m.scheduleRotation(s, after)
	if s.rot.carrier != after || !s.rot.deadline.After(time.Now().Add(rotationMin-time.Second)) {
		t.Fatal("no new lifetime for the new connection")
	}
	perfAlive(t, perfConnect(t, env))

	// The supervisor whose connects failed rotates once a connect succeeds, and its failures reset.
	failed.rot.carrier = m.current.Load()
	m.changedAt.Store(time.Now().Add(-2 * m.health.switchDwell).UnixNano())
	m.rotationDue(t.Context(), failed)
	if failed.rot.failures != 0 || rotations(failed) != 1 {
		t.Fatalf("after a rotation: %d failures, %d rotations", failed.rot.failures, rotations(failed))
	}
}

// perfAlive waits up to 10 s for the tunnel to carry bulk data: a liveness check that does not depend on a fixed
// window (a TCP rotation may cost the inner flow a retransmission timeout, and -race slows everything).
func perfAlive(t *testing.T, link *perfLink) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		r := perfRunBulk(t, link, perfBulk{measure: 500 * time.Millisecond})
		if r["goodput_mbit"].(float64) > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no traffic within 10 s")
		}
	}
}

// TestRotationBackoff: failed rotations back off from rotationRetry, doubling, up to rotationMax.
func TestRotationBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute,
		5: 8 * time.Minute, 7: 32 * time.Minute, 8: rotationMax, 100: rotationMax} {
		if got := rotationBackoff(n); got != want {
			t.Errorf("after %d failures: %v, want %v", n, got, want)
		}
	}
}

// TestRotationOnlyAtStrong: at 关闭 (no obfuscation) and below 强, rotation never schedules, even with the switch on.
func TestRotationOnlyAtStrong(t *testing.T) {
	for _, level := range []cover.Level{cover.Off, cover.Balanced} {
		env := perfStart(t, perfPath{carrier: CarrierHTTPS3, level: level})
		m := env.client.mgr
		s := &supervisor{rot: rotationState{on: true}}
		m.scheduleRotation(s, m.current.Load())
		if s.rot.timer != nil {
			stopTimer(&s.rot.timer)
			t.Fatalf("a rotation was scheduled at level %v", level)
		}
	}
}

// TestRotationInTheSupervisor runs the hook lines with rotation on: the tunnel's own supervisor rotates once to the
// same kind and the arbiter records it; with the switch off it never does.
func TestRotationInTheSupervisor(t *testing.T) {
	for _, on := range []bool{true, false} {
		t.Run(fmt.Sprintf("on=%v", on), func(t *testing.T) {
			var recorded atomic.Int32
			t.Cleanup(func() {
				carrierRotation.Store(false)
				rotationTest.Store(nil)
			})
			carrierRotation.Store(on)
			rotationTest.Store(&rotationOverrides{lifetime: 300 * time.Millisecond, recorded: func() { recorded.Add(1) }})
			env := perfStart(t, perfPath{carrier: CarrierHTTPS3, level: cover.Strong})
			m := env.client.mgr
			before := m.current.Load()
			// The carrier change of the start is outside switchDwell for this test.
			m.changedAt.Store(time.Now().Add(-2 * m.health.switchDwell).UnixNano())
			deadline := time.Now().Add(3 * time.Second)
			for recorded.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			after := m.current.Load()
			if on {
				if recorded.Load() < 1 || after == before || after.conn.kind() != CarrierHTTPS3 {
					t.Fatalf("no rotation in the supervisor (recorded %d, same carrier %v)", recorded.Load(), after == before)
				}
				return
			}
			if recorded.Load() != 0 || after != before {
				t.Fatal("a rotation with the switch off")
			}
		})
	}
}

// TestRotationOffByDefault: a tunnel started with carrierRotation off never schedules a rotation.
func TestRotationOffByDefault(t *testing.T) {
	if newRotationState().on {
		t.Fatal("rotation on by default")
	}
	s := &supervisor{rot: newRotationState()}
	(&carrierManager{}).scheduleRotation(s, &activeCarrier{})
	if s.rot.timer != nil {
		t.Fatal("a rotation was scheduled with rotation off")
	}
}

// TestRotationKeepsRawUDP: a raw UDP carrier is never rotated (tryCarrier dials only HTTPS/3 and TCP: a rotation
// would change the kind), nor is a kind no longer allowed.
func TestRotationKeepsRawUDP(t *testing.T) {
	env := perfStart(t, perfPath{carrier: CarrierUDP, level: cover.Off})
	m := env.client.mgr
	before := m.current.Load()
	if err := m.rotate(t.Context()); !errors.Is(err, errRotationSkipped) || m.current.Load() != before {
		t.Fatalf("a raw UDP carrier was rotated: %v (kind now %v)", err, m.current.Load().conn.kind())
	}
}
