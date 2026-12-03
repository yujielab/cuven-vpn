package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestIdleState: envelopes count as idle once no inner packet crossed for innerIdleAfter or while asleep; an inner
// packet ends it and wakes the waiters.
func TestIdleState(t *testing.T) {
	var s idleState
	now := time.Unix(1000, 0)
	s.init(now)
	if !s.noteSend(now.Add(time.Second), false) || s.sent.Load() != 0 {
		t.Fatal("idle one second after start")
	}
	later := now.Add(innerIdleAfter + time.Second)
	if s.noteSend(later, false) || s.sent.Load() != 1 {
		t.Fatal("a keepalive after the threshold not counted as idle")
	}
	woken := *s.wake.Load()
	if !s.noteSend(later, true) || s.idle(later) {
		t.Fatal("inner data did not end idle")
	}
	select {
	case <-woken:
	default:
		t.Fatal("the end of idle woke nobody")
	}
	s.asleep.Store(true)
	if !s.idle(later) || s.noteSend(later, false) || s.sent.Load() != 2 {
		t.Fatal("asleep is not idle")
	}
	s.noteInner(later)
	if s.asleep.Load() {
		t.Fatal("an inner packet did not end sleep")
	}
}

// TestTunnelLocalIdle (COST-5a): on a real tunnel, after the idle threshold, envelopes the tunnel still sends
// (WireGuard keepalives here) count in IdlePacketsSent and arm no throttle window; inner traffic ends idle and
// WaitInner returns; Sleep and Wake work without traffic.
func TestTunnelLocalIdle(t *testing.T) {
	saved := innerIdleAfter
	innerIdleAfter = 200 * time.Millisecond
	t.Cleanup(func() { innerIdleAfter = saved })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, env.cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	if idle, _ := client.InnerIdle(); idle {
		t.Fatal("idle right after traffic")
	}
	time.Sleep(innerIdleAfter + 50*time.Millisecond)
	if idle, _ := client.InnerIdle(); !idle {
		t.Fatal("not idle after the threshold")
	}
	// Close any window an earlier send armed, then send keepalives while idle.
	client.mgr.sendSeen.Store(false)
	before := client.IdlePacketsSent()
	if ka := client.mgr.peerKeepalive.Load(); ka != nil {
		for range 3 {
			(*ka)()
			time.Sleep(20 * time.Millisecond)
		}
	}
	if got := client.IdlePacketsSent() - before; got < 3 {
		t.Fatalf("%d idle envelopes counted for 3 keepalives", got)
	}
	if client.mgr.sendSeen.Load() {
		t.Fatal("an idle keepalive armed a throttle window")
	}
	done := make(chan time.Time, 1)
	go func() { done <- client.WaitInner(ctx) }()
	select {
	case <-done:
		t.Fatal("WaitInner returned while idle")
	case <-time.After(100 * time.Millisecond):
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	select {
	case at := <-done:
		if at.IsZero() || time.Since(at) > 5*time.Second {
			t.Fatalf("WaitInner returned %v", at)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("inner traffic did not end the wait")
	}
	client.Sleep()
	if idle, _ := client.InnerIdle(); !idle {
		t.Fatal("not idle after Sleep")
	}
	client.Wake()
	if idle, _ := client.InnerIdle(); idle {
		t.Fatal("still idle after Wake within the threshold")
	}
}
