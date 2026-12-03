package cover

import (
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"time"
)

// SimResult is what a machine set scheduled on a synthetic trace.
type SimResult struct {
	// Real is the number of real packets in the trace.
	Real int
	// Dummies is the number of upstream dummies the machines scheduled, and Requested the downstream envelopes
	// they asked the relay for.
	Dummies, Requested int
	// Digest identifies the schedule (every event's offset, class and request), for determinism checks.
	Digest [32]byte
	// Truncated is set when the run stopped early at a cut-off; WorkExceeded tells which: the work cut-off
	// (simWorkPerEvent budgeted draws per trace event, in every run) rather than the scheduling budget of
	// SimulateBounded.
	Truncated, WorkExceeded bool
}

// simWorkPerEvent bounds the draws a simulation allows per trace event, on top of a fixed allowance of MaxWork for
// the start and the final drain: the built-in machines v1 make fewer than 2 per event on long traces, and at most
// 364 outside the loop on short ones.
const simWorkPerEvent = 64

// Simulate runs set (a client set) on a synthetic, seeded trace of real packets at profile p: bursts of traffic
// with idle gaps, new flows and carrier changes, the timer driven at every deadline. It is the module cases' and
// the machine search's common bench (WP-KINDS, WP-SEARCH); it counts what was scheduled, before the engine's
// budget and caps, so it bounds what a set asks for. events is capped at 100,000. A run stops early, with
// Truncated and WorkExceeded set, once the machines made more than simWorkPerEvent (64) budgeted draws per trace
// event plus MaxWork (offsets, classes and gap-filler draws, as MaxWork counts them); the built-in machines never
// reach it (TestSimulateWorkCutoff pins that over profiles, trace lengths and seeds).
func Simulate(set *Set, seed uint64, events int, p Profile) SimResult {
	return SimulateBounded(set, seed, events, p, 0)
}

// SimulateBounded is Simulate with a cut-off, for code that runs an untrusted set (module cases in the extension):
// it stops once the set scheduled more than maxScheduled dummies plus requested envelopes, or made more than
// simWorkPerEvent draws per trace event plus MaxWork, and reports Truncated (and WorkExceeded for the latter).
// maxScheduled 0 means no cut-off on scheduling; a negative maxScheduled allows nothing.
func SimulateBounded(set *Set, seed uint64, events int, p Profile, maxScheduled int) SimResult {
	events = min(max(events, 0), 100_000)
	maxWork := int64(simWorkPerEvent)*int64(events) + MaxWork
	script := rand.New(rand.NewPCG(seed, 0x636d72))
	epoch := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	allow := 0
	rt := NewRuntime(set, SeededRand(seed), epoch, func(time.Time) bool { allow++; return allow%3 == 1 })
	var res SimResult
	h := sha256.New()
	var buf [8]byte
	push := func(e Event) {
		res.Dummies++
		res.Requested += e.Request.Count
		binary.BigEndian.PutUint64(buf[:], uint64(e.At.Sub(epoch)))
		h.Write(buf[:])
		h.Write([]byte{byte(e.Class)})
		binary.BigEndian.PutUint64(buf[:], uint64(e.Request.Count))
		h.Write(buf[:])
		binary.BigEndian.PutUint64(buf[:], uint64(e.Request.Window))
		h.Write(buf[:])
		binary.BigEndian.PutUint64(buf[:], uint64(e.Request.Delay))
		h.Write(buf[:])
	}
	now := epoch
	lastReal := epoch
	rt.Dispatch(EvCarrierUp, p, now, Inputs{Room: MaxEmit}, push)
	over := func() bool {
		if maxScheduled != 0 && res.Dummies+res.Requested > max(maxScheduled, 0) {
			res.Truncated = true
		}
		if rt.Work() > maxWork {
			res.Truncated, res.WorkExceeded = true, true
		}
		return res.Truncated
	}
	timers := func(until time.Time) {
		for range 10_000 {
			d, ok := rt.Deadline(p)
			if !ok || d.After(until) || over() {
				return
			}
			rt.Dispatch(EvTimer, p, d, Inputs{Room: MaxEmit}, push)
		}
	}
	for range events {
		if over() {
			break
		}
		gap := time.Duration(script.ExpFloat64() * float64(5*time.Millisecond))
		switch script.IntN(200) {
		case 0:
			gap += time.Duration(script.Int64N(int64(20 * time.Second)))
		case 1:
			rt.Dispatch(EvFlowStart, p, now, Inputs{Room: MaxEmit, SRTT: 60 * time.Millisecond}, push)
		case 2:
			rt.Dispatch(EvCarrierUp, p, now, Inputs{Room: MaxEmit}, push)
		}
		timers(now.Add(gap))
		now = now.Add(gap)
		res.Real++
		if silence := now.Sub(lastReal); silence >= IdleEventFloor {
			rt.Dispatch(EvIdleEnd, p, now, Inputs{Room: MaxEmit, Silence: silence}, push)
		}
		lastReal = now
		rt.Dispatch(EvRealSent, p, now, Inputs{Room: MaxEmit}, push)
	}
	if !over() {
		timers(now.Add(MaxOffset))
		over()
	}
	copy(res.Digest[:], h.Sum(nil))
	return res
}
