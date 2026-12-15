package wg

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// R21 mobile-10: the careful-resume sampler ticks every second while the carrier carries traffic and holds no
// timer while the tunnel is idle, so an idle tunnel's timer fires are the keepers' alone. An inner packet resumes it.
func TestCarefulResumeSamplerParksWhileIdle(t *testing.T) {
	if !CarefulResume() {
		t.Skip("careful resume is off in this build")
	}
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	tunnel, err := Open(ctx, env.cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, itestClient, itestServer, 600)

	// Active: the sampler fires about once a second.
	start := resumeSampleFires.Load()
	deadline := time.Now().Add(10 * time.Second)
	for resumeSampleFires.Load() == start {
		if time.Now().After(deadline) {
			t.Fatal("the sampler never fired on an active tunnel")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Idle: after the tick under way, none.
	tunnel.mgr.idle.lastInner.Store(time.Now().Add(-time.Hour).UnixNano())
	time.Sleep(resumeSampleEvery + 200*time.Millisecond)
	idleAt := resumeSampleFires.Load()
	time.Sleep(3*resumeSampleEvery + 300*time.Millisecond)
	if got := resumeSampleFires.Load() - idleAt; got != 0 {
		t.Fatalf("the sampler fired %d times in three periods of an idle tunnel", got)
	}

	// An inner packet resumes it.
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, itestClient, itestServer, 600)
	deadline = time.Now().Add(10 * time.Second)
	for resumeSampleFires.Load() == idleAt {
		if time.Now().After(deadline) {
			t.Fatal("the sampler did not resume after an inner packet")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The lab's kill-switch: with "idle-sampler" off the sampler ticks on an idle tunnel as it did before.
func TestCarefulResumeSamplerLabOff(t *testing.T) {
	if !CarefulResume() {
		t.Skip("careful resume is off in this build")
	}
	t.Cleanup(func() { applyBuiltins("") })
	applyBuiltins("")
	if !idleSampler.Load() {
		t.Fatal("idle-sampler is not on by default")
	}
	applyBuiltins("idle-sampler")
	if idleSampler.Load() {
		t.Fatal("CUVEN_LAB_OFF did not turn idle-sampler off")
	}
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	tunnel, err := Open(ctx, env.cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, itestClient, itestServer, 600)
	tunnel.mgr.idle.lastInner.Store(time.Now().Add(-time.Hour).UnixNano())
	before := resumeSampleFires.Load()
	time.Sleep(2*resumeSampleEvery + 500*time.Millisecond)
	if got := resumeSampleFires.Load() - before; got < 2 {
		t.Fatalf("with the built-in off the sampler fired %d times in 2.5 periods of an idle tunnel, want at least 2", got)
	}
}

// R21 review G1-1: a carrier that sits idle longer than resumeTTL and still hears from the relay keeps its
// remembered window, as it did when the sampler ticked every second: the parked sampler samples once at each
// keepalive the idle tunnel sends, with no timer of its own. A carrier that stops hearing from the relay lets the
// entry expire, as before. Virtual time; the connection's counters are injected.
func TestCarefulResumeMemoryOutlivesIdle(t *testing.T) {
	if !CarefulResume() {
		t.Skip("careful resume is off in this build")
	}
	synctest.Test(t, func(t *testing.T) {
		r := newCarrierResume(netip.MustParseAddrPort("192.0.2.77:443"), "g1-1-test")
		defer func() {
			resumeMem.mu.Lock()
			delete(resumeMem.m, r.key())
			resumeMem.mu.Unlock()
		}()
		var idle, delivering atomic.Bool
		var received atomic.Uint64
		wake, beat := make(chan struct{}), make(chan struct{})
		r.idle = idle.Load
		r.park = func(done <-chan struct{}) (bool, bool) {
			select {
			case <-wake:
				return true, true
			case <-beat:
				return false, true
			case <-done:
				return false, false
			}
		}
		const cwnd = 100 * 1252
		stats := func() resumeStats {
			if delivering.Load() {
				received.Add(100) // the relay's acknowledgement of the last keepalive, at least
			}
			return resumeStats{received: received.Load(), cwnd: cwnd, rtt: 50 * time.Millisecond}
		}
		done := make(chan struct{})
		exited := make(chan struct{})
		go func() { defer close(exited); r.run(done, stats) }()
		defer func() { close(done); <-exited }()

		// Active: the sampler ticks and remembers the window.
		delivering.Store(true)
		time.Sleep(3*resumeSampleEvery + time.Millisecond)
		synctest.Wait()
		if got, _, ok := r.lookup(); !ok || got != cwnd {
			t.Fatalf("active carrier: lookup %d, %v", got, ok)
		}

		// Idle for longer than resumeTTL, a keepalive every 20 s, the relay answering: no timer fire, and the
		// entry is still there at the end.
		idle.Store(true)
		time.Sleep(resumeSampleEvery + time.Millisecond) // the tick under way
		synctest.Wait()
		fires := resumeSampleFires.Load()
		for range int((resumeTTL + 5*time.Minute) / (20 * time.Second)) {
			time.Sleep(20 * time.Second)
			beat <- struct{}{}
		}
		synctest.Wait()
		if got := resumeSampleFires.Load() - fires; got != 0 {
			t.Fatalf("%d timer fires on the idle carrier", got)
		}
		if got, _, ok := r.lookup(); !ok || got != cwnd {
			t.Fatalf("idle %v, the relay still answering: lookup %d, %v; a replaced carrier would start from the initial window",
				resumeTTL+5*time.Minute, got, ok)
		}

		// The relay stops answering (an outage on an idle tunnel): the keepalives go on, nothing refreshes the
		// entry, and it expires after resumeTTL.
		delivering.Store(false)
		for range int((resumeTTL + time.Minute) / (20 * time.Second)) {
			time.Sleep(20 * time.Second)
			beat <- struct{}{}
		}
		synctest.Wait()
		if _, _, ok := r.lookup(); ok {
			t.Fatalf("a carrier that heard nothing for %v still has its window remembered", resumeTTL+time.Minute)
		}
	})
}

// The manager's half: a waiter on an idle tunnel returns at the next WireGuard keepalive sent, and at an inner
// packet.
func TestWaitInnerOrBeat(t *testing.T) {
	m := newTestManager()
	m.idle.init(time.Now().Add(-time.Hour)) // idle
	type result struct{ inner, ok bool }
	got := make(chan result, 1)
	done := make(chan struct{})
	defer close(done)
	wait := func() {
		go func() {
			inner, ok := m.waitInnerOrBeat(done)
			got <- result{inner, ok}
		}()
	}
	expect := func(what string, want result) {
		t.Helper()
		select {
		case r := <-got:
			if r != want {
				t.Fatalf("%s: %+v, want %+v", what, r, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the waiter did not return", what)
		}
	}
	wait()
	for m.idle.beat.Load() == nil { // the waiter is in place
		time.Sleep(time.Millisecond)
	}
	select {
	case r := <-got:
		t.Fatalf("returned %+v with nothing sent", r)
	case <-time.After(50 * time.Millisecond):
	}
	m.idle.noteBeat()
	expect("a keepalive", result{false, true})
	m.idle.noteBeat() // nobody waits: nothing happens
	wait()
	for m.idle.beat.Load() == nil {
		time.Sleep(time.Millisecond)
	}
	m.idle.noteInner(time.Now())
	expect("an inner packet", result{true, true})
}
