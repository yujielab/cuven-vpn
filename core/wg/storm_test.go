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

// TestReconnectStormEndsAfterTraffic: a carrier that carried inner data for longer than the young threshold ends
// the storm, so its death is followed by an immediate reconnect, as before (a merely flaky link, R4's review).
func TestReconnectStormEndsAfterTraffic(t *testing.T) {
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
	// The young rule's 4 × SRTT reads the carrier's real smoothed RTT (hs 51688b3).
	if m.current.Load().conn.kind() != CarrierHTTPS3 || m.lastSRTT.Load() <= 0 {
		t.Fatalf("lastSRTT %v on a %v carrier", time.Duration(m.lastSRTT.Load()), m.current.Load().conn.kind())
	}
	// The current carrier lived past the young threshold and carried inner data; its death reconnects at once.
	m.installedAt.Add(-int64(2 * time.Second))
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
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
		t.Fatalf("reconnect after a carrier that carried traffic took %v: the storm's backoff was kept", took)
	}
}

// TestReconnectStormNeverSpendsBudget: a sustained storm is held by the backoff and never fails the tunnel: the
// outage budget counts only time without a carrier within one recovery (at most the 4 s step and a race), never a
// carrier's life or earlier recoveries (R4's review). The budget here is 6 s, past the last backoff step.
func TestReconnectStormNeverSpendsBudget(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	health := itestHealth()
	health.outage = 6 * time.Second
	client := itestOpen(t, ctx, env.cfg, health)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	stop := make(chan struct{})
	defer close(stop)
	go killYoung(client.mgr, stop)
	select {
	case <-client.tun.done:
		t.Fatalf("a storm failed the tunnel: %v", client.failed())
	case <-time.After(20 * time.Second):
	}
}

// waitLiveCarrier waits for a current carrier that is still open: right after a storm the current one may be a
// carrier killYoung closed whose death the supervisor has not handled yet.
func waitLiveCarrier(t *testing.T, ctx context.Context, m *carrierManager) *activeCarrier {
	t.Helper()
	for {
		if cur := m.current.Load(); cur != nil {
			select {
			case <-cur.conn.done():
			default:
				return cur
			}
		}
		if ctx.Err() != nil {
			t.Fatal("no live carrier")
		}
		time.Sleep(5 * time.Millisecond)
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

// TestReconnectStormIgnoresInjectedInner (review): an envelope the relay injects is counted as inner by the receive
// path before authentication; it must not make a carrier look like it carried traffic, or a hostile relay could hold
// the client to one handshake per second. Only the client's own sends and packets wireguard-go authenticated count.
func TestReconnectStormIgnoresInjectedInner(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, env.cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	m := client.mgr
	// The storm starts after the round trip's inner packets, which really crossed: the carrier's backdated life
	// below must not reach back to them (CI run 48235179428: a carrier installed 1.9998 s after the round trip,
	// backdated by a fixed 2 s, counted the round trip's reply as traffic it carried, and the storm ended).
	stormStart := time.Now()
	stop := make(chan struct{})
	killed := make(chan struct{})
	go func() { defer close(killed); killYoung(m, stop) }()
	time.Sleep(2 * time.Second)
	close(stop)
	<-killed
	cur := waitLiveCarrier(t, ctx, m)
	// The carrier lived past the young threshold (it dates from the storm's start, 2 s ago, against max(1 s, 4 ×
	// SRTT)), carried nothing since, and the receive path saw an "inner" packet the relay made up.
	m.installedAt.Store(stormStart.UnixNano() + 1)
	if lived := time.Since(stormStart); lived < max(time.Second, 4*time.Duration(m.lastSRTT.Load())) {
		t.Fatalf("the carrier lived %v: not past the young threshold", lived)
	}
	if m.carriedInnerSince(m.installedAt.Load()) {
		t.Fatal("inner data crossed during the storm: the test's premise does not hold")
	}
	m.idle.noteInner(time.Now())
	before := m.reconnects.Load()
	start := time.Now()
	_ = cur.conn.Close()
	for m.reconnects.Load() == before {
		if time.Since(start) > 10*time.Second {
			t.Fatal("no reconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if took := time.Since(start); took < 150*time.Millisecond {
		t.Fatalf("reconnect after %v: an injected packet ended the storm", took)
	}
}
