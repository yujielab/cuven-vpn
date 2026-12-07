package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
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

// TestWakeCounts (for 对比测试, app's request): Wakes counts every Wake that ended a Sleep; WakeRedials only the
// redials the supervisor performed, not a wake whose carrier was spared or whose switch was off.
func TestWakeCounts(t *testing.T) {
	var none *Tunnel
	if w, r := none.WakeCounts(); w != -1 || r != -1 {
		t.Fatalf("nil tunnel: %d, %d", w, r)
	}
	client, _, ctx := openWake(t, true)
	checkWakeCounts(t, client, ctx)
}

// TestWakeCountsWithFlowDuplication: LOSSY-E's copies (the burst tail sent after Sleep, the relay's copies received)
// are not inner activity, so they never end Sleep and every wake is still counted.
func TestWakeCountsWithFlowDuplication(t *testing.T) {
	env := newTestEnv(t, true, 0)
	env.cfg.FlowDuplication = true
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	client, err := open(ctx, env.cfg, 1280, wakeHealth())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	checkWakeCounts(t, client, ctx)
}

func checkWakeCounts(t *testing.T, client *Tunnel, ctx context.Context) {
	t.Helper()
	m := client.mgr
	if w, r := client.WakeCounts(); w != 0 || r != 0 {
		t.Fatalf("after open: %d wakes, %d redials", w, r)
	}
	client.Wake(true) // not asleep: no wake
	sleepPast(client)
	client.Wake(false) // a wake, the switch off: no redial
	sleepPast(client)
	if err := m.migrate(ctx, m.current.Load(), m.currentHint()); err != nil { // fresh: spared
		t.Fatal(err)
	}
	client.Wake(true)
	sleepPast(client)
	before := m.reconnects.Load()
	client.Wake(true) // stale: redialled
	for m.reconnects.Load() == before {
		if ctx.Err() != nil {
			t.Fatal("no redial")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if w, r := client.WakeCounts(); w != 3 || r != 1 {
		t.Fatalf("%d wakes, %d redials, want 3 and 1", w, r)
	}
}

// TestWakeRedialWaitsForNetwork (app's review): a wake redial that finds no usable network is not dropped; the next
// usable network runs it, rather than migrating the stale carrier.
func TestWakeRedialWaitsForNetwork(t *testing.T) {
	client, _, ctx := openWake(t, false) // raw UDP: a socket swap would prove nothing
	m := client.mgr
	sleepPast(client)
	if !client.NetworkChanged(netpath.Hint{Available: false}) {
		t.Fatal("NetworkChanged refused")
	}
	time.Sleep(100 * time.Millisecond)
	before := m.reconnects.Load()
	if !client.Wake(true) {
		t.Fatal("Wake did not ask for the redial")
	}
	time.Sleep(300 * time.Millisecond)
	if n := m.reconnects.Load() - before; n != 0 {
		t.Fatalf("%d reconnects without a usable network", n)
	}
	client.NetworkChanged(netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4})
	for m.reconnects.Load() == before {
		if ctx.Err() != nil {
			t.Fatal("the network came back and the stale carrier was not redialled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, r := client.WakeCounts(); r != 1 {
		t.Fatalf("%d wake redials counted", r)
	}
	// The pending redial belongs to its wake alone: Sleep clears it (review).
	sleepPast(client)
	client.NetworkChanged(netpath.Hint{Available: false})
	time.Sleep(100 * time.Millisecond)
	client.Wake(true)
	time.Sleep(100 * time.Millisecond)
	if !m.idle.wakePending.Load() {
		t.Fatal("no pending redial without a network")
	}
	client.Sleep()
	if m.idle.wakePending.Load() {
		t.Fatal("Sleep left the pending redial of the earlier wake")
	}
	client.Wake(false)
}

// TestWakeAnswers pins Tunnel.Wake's answer, which Engine.Wake returns to the extension (it skips its own post-wake
// check exactly when true). False: no Sleep pending, the switch off, a sleep shorter than the idle timeout, a carrier
// fresh since the sleep (installed or validated before the Wake). True: a stale carrier (redialled). Also true, and
// pinned elsewhere: no usable network (the redial waits for one: TestWakeRedialWaitsForNetwork); freshness that
// lands after Wake but before the supervisor's re-check keeps the carrier (TestRedialAfterSleepChecksAgain).
func TestWakeAnswers(t *testing.T) {
	client, _, ctx := openWake(t, true)
	m := client.mgr
	if client.Wake(true) {
		t.Fatal("true without a pending Sleep")
	}
	sleepPast(client)
	if client.Wake(false) {
		t.Fatal("true with the switch off")
	}
	client.Sleep()
	if client.Wake(true) {
		t.Fatal("true after a short sleep")
	}
	sleepPast(client)
	if err := m.migrate(ctx, m.current.Load(), m.currentHint()); err != nil {
		t.Fatal(err)
	}
	if client.Wake(true) {
		t.Fatal("true for a carrier fresh since the sleep")
	}
	sleepPast(client)
	before := m.reconnects.Load()
	if !client.Wake(true) {
		t.Fatal("false for a stale carrier")
	}
	for m.reconnects.Load() == before {
		if ctx.Err() != nil {
			t.Fatal("no redial")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Freshness that lands before Wake: no redial asked, the carrier kept.
	sleepPast(client)
	if !m.staleAfterSleep() {
		t.Fatal("not stale after a long sleep")
	}
	m.freshAt.Store(time.Now().UnixNano())
	before = m.reconnects.Load()
	if client.Wake(true) {
		t.Fatal("Wake did not see the freshness that landed before it")
	}
	time.Sleep(300 * time.Millisecond)
	if m.reconnects.Load() != before {
		t.Fatal("a fresh carrier was replaced")
	}
}
