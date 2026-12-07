package wg

import (
	"context"
	"testing"
	"time"
)

// wakeHealth shortens the HTTPS/3 idle timeout so a real sleep outlasts it in a test: no freshAt is written by hand.
func wakeHealth() healthConfig {
	h := itestHealth()
	h.quicIdle, h.quicKeepAlive, h.relayIdle = 2*time.Second, 400*time.Millisecond, 2500*time.Millisecond
	return h
}

func openWake(t *testing.T, https3 bool) (*Tunnel, *testEnv, context.Context) {
	t.Helper()
	env := newTestEnv(t, https3, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	client, err := open(ctx, env.cfg, 1280, wakeHealth())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	return client, env, ctx
}

// sleepPast sleeps (Tunnel.Sleep) for longer than the carrier's idle timeout, for real.
func sleepPast(client *Tunnel) {
	client.Sleep()
	time.Sleep(max(client.mgr.health.quicIdle, client.mgr.health.relayIdle) + 300*time.Millisecond)
}

// TestWakeSparesCarrierInstalledDuringSleep (R5, M7): the install stamp itself spares a carrier the watchdog
// installed while the device slept; nothing writes freshAt by hand.
func TestWakeSparesCarrierInstalledDuringSleep(t *testing.T) {
	client, _, ctx := openWake(t, true)
	m := client.mgr
	client.Sleep()
	old := m.current.Load()
	_ = old.conn.Close()
	for cur := m.current.Load(); cur == nil || cur == old; cur = m.current.Load() {
		if ctx.Err() != nil {
			t.Fatal("no reconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(m.health.quicIdle + 300*time.Millisecond)
	before := m.reconnects.Load()
	if client.Wake(true) {
		t.Fatal("Wake redialled the carrier installed during the sleep")
	}
	time.Sleep(300 * time.Millisecond)
	if n := m.reconnects.Load() - before; n != 0 {
		t.Fatalf("%d extra reconnects", n)
	}
}

// TestWakeSparesValidatedMigration (R5, M8): an HTTPS/3 carrier migrated (relay-validated) after the sleep began
// is spared.
func TestWakeSparesValidatedMigration(t *testing.T) {
	client, _, ctx := openWake(t, true)
	m := client.mgr
	sleepPast(client)
	if err := m.migrate(ctx, m.current.Load(), m.currentHint()); err != nil {
		t.Fatal(err)
	}
	if client.Wake(true) {
		t.Fatal("Wake redialled an HTTPS/3 carrier the relay validated after the sleep")
	}
}

// TestWakeRedialsAfterUDPSocketSwap (R5, M4): a raw UDP socket swap after the sleep proves nothing about the
// relay's session: Wake still redials.
func TestWakeRedialsAfterUDPSocketSwap(t *testing.T) {
	client, _, ctx := openWake(t, false)
	m := client.mgr
	if m.current.Load().conn.kind() != CarrierUDP {
		t.Fatalf("carrier %v", m.current.Load().conn.kind())
	}
	sleepPast(client)
	if err := m.migrate(ctx, m.current.Load(), m.currentHint()); err != nil {
		t.Fatal(err)
	}
	if m.freshAt.Load() > m.idle.sleptAt.Load() {
		t.Fatal("the UDP socket swap marked the carrier fresh")
	}
	if !client.Wake(true) {
		t.Fatal("Wake did not redial after a long sleep and a UDP socket swap")
	}
}

// TestWakeHTTPS3UsesQUICIdle (R5, M6): on HTTPS/3 a sleep longer than the QUIC idle timeout but shorter than the
// relay's TCP/UDP timeout is stale.
func TestWakeHTTPS3UsesQUICIdle(t *testing.T) {
	client, _, _ := openWake(t, true)
	client.Sleep()
	time.Sleep(client.mgr.health.quicIdle + 200*time.Millisecond) // < relayIdle
	if !client.mgr.staleAfterSleep() {
		t.Fatal("an HTTPS/3 carrier past the QUIC idle timeout is not stale")
	}
	client.Wake(false)
}

// TestRedialAfterSleepChecksAgain (R5, M3): freshness that lands between Wake and the supervisor spares the
// carrier in redialAfterSleep itself.
func TestRedialAfterSleepChecksAgain(t *testing.T) {
	client, _, ctx := openWake(t, true)
	m := client.mgr
	sleepPast(client)
	if err := m.migrate(ctx, m.current.Load(), m.currentHint()); err != nil { // fresh again
		t.Fatal(err)
	}
	cur, before := m.current.Load(), m.reconnects.Load()
	m.redialAfterSleep(ctx, &supervisor{})
	if m.current.Load() != cur || m.reconnects.Load() != before {
		t.Fatal("redialAfterSleep replaced a carrier fresh since the sleep")
	}
	client.Wake(false)
}
