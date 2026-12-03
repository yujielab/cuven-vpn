package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// killYoung closes every carrier as soon as it is installed, as a hostile relay that grants each carrier and
// drops it at once (or an on-path attacker resetting the TCP carrier), until stop closes.
func killYoung(m *carrierManager, stop <-chan struct{}) {
	var last *activeCarrier
	for {
		select {
		case <-stop:
			return
		default:
		}
		if cur := m.current.Load(); cur != nil && cur != last {
			last = cur
			_ = cur.conn.Close()
		}
		time.Sleep(time.Millisecond)
	}
}

// TestReconnectStormBacksOff is R4's hostile-relay probe: with every HTTPS/3 carrier closed as soon as it is
// installed, the client reconnected 872 times in 3 s. The backoff now carries across recoveries while carriers die
// young: at most about 10 reconnects in 3 s.
func TestReconnectStormBacksOff(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, env.cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	m := client.mgr
	before := m.reconnects.Load()
	stop := make(chan struct{})
	go killYoung(m, stop)
	time.Sleep(3 * time.Second)
	close(stop)
	n := m.reconnects.Load() - before
	t.Logf("%d reconnects in 3 s of a storm", n)
	if n > 10 {
		t.Fatalf("%d reconnects in 3 s: no backoff across recoveries", n)
	}
	if n < 2 {
		t.Fatalf("%d reconnects: the client stopped trying", n)
	}
}

// TestReconnectStormEndsAfterHealthyCarrier: a carrier that lived health.stormHealthy ends the storm, so its death is
// followed by an immediate reconnect, as before.
func TestReconnectStormEndsAfterHealthyCarrier(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, env.cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	m := client.mgr
	// A storm's worth of young deaths first.
	stop := make(chan struct{})
	go killYoung(m, stop)
	time.Sleep(2 * time.Second)
	close(stop)
	waitCarrier(t, ctx, m)
	// The current carrier "lived" stormHealthy; its death reconnects at once.
	m.installedAt.Add(-int64(m.health.stormHealthy))
	before := m.reconnects.Load()
	start := time.Now()
	_ = m.current.Load().conn.Close()
	for m.reconnects.Load() == before {
		if time.Since(start) > 5*time.Second {
			t.Fatal("no reconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("reconnect after a healthy carrier took %v: the storm's backoff was kept", took)
	}
}

// TestReconnectStormFailsTunnel: a sustained storm spends the outage budget and fails the tunnel (the app then
// reconnects with its own backoff) instead of reconnecting forever.
func TestReconnectStormFailsTunnel(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	health := itestHealth()
	health.outage = 3 * time.Second
	client := itestOpen(t, ctx, env.cfg, health)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	stop := make(chan struct{})
	defer close(stop)
	go killYoung(client.mgr, stop)
	select {
	case <-client.tun.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the tunnel survived a 30 s storm with a 3 s outage budget")
	}
	if client.failed() == nil {
		t.Fatal("the tunnel closed without a failure")
	}
}

func waitCarrier(t *testing.T, ctx context.Context, m *carrierManager) {
	t.Helper()
	for m.current.Load() == nil {
		if ctx.Err() != nil {
			t.Fatal("no carrier")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestReconnectStormEndsWithoutRecovery (review): a storm's state does not outlive it. After stormHealthy without a
// recovery (the storm's carrier was replaced by an upgrade, a rotation or the throttle controller, not killed), a
// young carrier's death is a new event: it reconnects at once instead of resuming the storm's backoff and budget,
// which could fail the tunnel on its first young death.
func TestReconnectStormEndsWithoutRecovery(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	health := itestHealth()
	health.stormHealthy = 500 * time.Millisecond
	client := itestOpen(t, ctx, env.cfg, health)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	m := client.mgr
	stop := make(chan struct{})
	go killYoung(m, stop)
	time.Sleep(2 * time.Second) // well into the backoff
	close(stop)
	waitCarrier(t, ctx, m)
	time.Sleep(health.stormHealthy + 100*time.Millisecond)
	// An upgrade just installed this carrier; it dies young.
	m.installedAt.Store(time.Now().UnixNano())
	before := m.reconnects.Load()
	start := time.Now()
	_ = m.current.Load().conn.Close()
	for m.reconnects.Load() == before {
		if time.Since(start) > 5*time.Second {
			t.Fatal("no reconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Fatalf("reconnect took %v: the old storm's backoff was resumed", took)
	}
}
