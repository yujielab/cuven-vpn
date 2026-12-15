package wg

import (
	"context"
	"testing"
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
