package wg

import (
	"context"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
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
	client.Wake(false)
	if idle, _ := client.InnerIdle(); idle {
		t.Fatal("still idle after Wake within the threshold")
	}
}

// cutProxy forwards UDP from clients to target, one upstream socket per client address, and can silently drop every
// flow it has seen so far (cut): a NAT binding or a relay session that expired while the device slept, with nothing
// answering. New client sockets get through.
type cutProxy struct {
	addr string
	mu   sync.Mutex
	dead map[string]bool
	seen map[string]bool
}

func startCutProxy(t *testing.T, target string) *cutProxy {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	to, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	p := &cutProxy{addr: front.LocalAddr().String(), dead: map[string]bool{}, seen: map[string]bool{}}
	ups := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		front.Close()
		p.mu.Lock()
		for _, up := range ups {
			up.Close()
		}
		p.mu.Unlock()
	})
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			key := from.String()
			p.mu.Lock()
			if p.dead[key] {
				p.mu.Unlock()
				continue
			}
			p.seen[key] = true
			up, ok := ups[key]
			if !ok {
				if up, err = net.DialUDP("udp", nil, to); err != nil {
					p.mu.Unlock()
					continue
				}
				ups[key] = up
				client := from
				go func() {
					rb := make([]byte, 65536)
					for {
						n, err := up.Read(rb)
						if err != nil {
							return
						}
						p.mu.Lock()
						dead := p.dead[client.String()]
						p.mu.Unlock()
						if !dead {
							_, _ = front.WriteToUDP(rb[:n], client)
						}
					}
				}()
			}
			p.mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	return p
}

func (p *cutProxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k := range p.seen {
		p.dead[k] = true
	}
}

// TestWakeRedialsAfterLongSleep (DESIGN19 REL-B): the path the carrier used died silently while the device slept
// (an expired NAT binding: a proxy drops the old flow). Woken after a sleep longer than the idle timeout, the tunnel redials at once; without it, the
// first packets wait for the stall watchdog, its probe and the wait before the redial. Reports both times.
func TestWakeRedialsAfterLongSleep(t *testing.T) {
	measure := func(t *testing.T, wake bool) time.Duration {
		env := newTestEnv(t, true, 0)
		proxy := startCutProxy(t, env.cfg.Endpoint)
		cfg := env.cfg
		cfg.Endpoint = proxy.addr
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		client, err := Open(ctx, cfg, 1280)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
		client.Sleep()
		proxy.cut() // The NAT binding expired during the sleep: the old flow goes nowhere, silently.
		before := client.mgr.reconnects.Load()
		start := time.Now()
		if wake {
			// The sleep lasted longer than the idle timeout.
			client.mgr.idle.sleptAt.Add(-int64(client.mgr.health.relayIdle) - int64(time.Second))
			client.mgr.freshAt.Store(client.mgr.idle.sleptAt.Load() - 1)
			if !client.Wake(true) {
				t.Fatal("Wake after a long sleep did not redial")
			}
		}
		for {
			if roundTripWithin(ctx, client, env, 300*time.Millisecond) {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("never recovered")
			}
		}
		took := time.Since(start)
		if wake && client.mgr.reconnects.Load() == before {
			t.Fatal("no reconnect after the wake redial")
		}
		return took
	}
	redial := measure(t, true)
	t.Logf("first packet after wake: %v with the wake redial", redial)
	if testing.Short() {
		return
	}
	probe := measure(t, false)
	t.Logf("first packet after wake: %v without it (stall watchdog and probe)", probe)
	if redial >= probe {
		t.Fatalf("the wake redial (%v) was not faster than the watchdog path (%v)", redial, probe)
	}
}

// roundTripWithin sends one packet up and reports whether its echo came back within d.
func roundTripWithin(ctx context.Context, client *Tunnel, env *testEnv, d time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	up := makeTestPacket("192.0.2.2", "198.51.100.8", 200)
	if err := client.WritePacket(up); err != nil {
		time.Sleep(d)
		return false
	}
	select {
	case got := <-env.server.tun.egress:
		_ = got
		return true
	case <-ctx.Done():
		return false
	}
}

// TestIdleCountsCover (R5, COST-5a): at 流量混淆 level 1 the cover sent while idle counts in IdlePacketsSent, one
// per envelope, and arms no throttle window; cover sent while active is not counted.
func TestIdleCountsCover(t *testing.T) {
	saved := innerIdleAfter
	innerIdleAfter = 200 * time.Millisecond
	t.Cleanup(func() { innerIdleAfter = saved })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cfg := env.cfg
	cfg.Obfuscation = cover.Balanced
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	before := client.IdlePacketsSent()
	if _, ok := client.mgr.sendCover(cover.PlainBody(), 64); !ok {
		t.Fatal("cover not sent")
	}
	if client.IdlePacketsSent() != before {
		t.Fatal("cover sent while active counted as idle")
	}
	time.Sleep(innerIdleAfter + 50*time.Millisecond)
	client.mgr.sendSeen.Store(false)
	before = client.IdlePacketsSent()
	const n = 5
	for range n {
		time.Sleep(10 * time.Millisecond) // the carrier's cover queue is shallow
		if _, ok := client.mgr.sendCover(cover.PlainBody(), 64); !ok {
			t.Fatal("cover not sent")
		}
	}
	// Keepalives may count too; at least every cover envelope does.
	if got := client.IdlePacketsSent() - before; got < n {
		t.Fatalf("%d idle envelopes counted for %d cover envelopes", got, n)
	}
	if client.mgr.sendSeen.Load() {
		t.Fatal("idle cover armed a throttle window")
	}
}

// TestWakeRedialOnlyWhenAskedAndStale (R5, REL-B): Wake redials only with the switch on (Wake(true)); it never
// replaces a carrier the relay showed fresh after the sleep began (installed, or migrated with its validation), so
// one wake reconnects at most once; and a mere network switch after the sleep does not block a needed redial.
func TestWakeRedialOnlyWhenAskedAndStale(t *testing.T) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client, err := Open(ctx, env.cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	m := client.mgr
	longSleep := func() {
		client.Sleep()
		m.idle.sleptAt.Add(-int64(m.health.relayIdle) - int64(time.Second))
		m.freshAt.Store(m.idle.sleptAt.Load() - 1)
	}
	// reconnectsAfter waits for want reconnects since before (up to 10 s), then 300 ms more for any extra one.
	reconnectsAfter := func(before, want int64) int64 {
		deadline := time.Now().Add(10 * time.Second)
		for m.reconnects.Load()-before < want && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		return m.reconnects.Load() - before
	}

	// The switch off: Wake only ends Sleep.
	before := m.reconnects.Load()
	longSleep()
	if client.Wake(false) || len(m.redialCh) != 0 || m.idle.asleep.Load() {
		t.Fatal("Wake(false) asked for a redial or did not end Sleep")
	}
	if n := reconnectsAfter(before, 0); n != 0 {
		t.Fatalf("%d reconnects with the switch off", n)
	}

	// A carrier the relay showed fresh after the sleep began (it came with the wake) is kept.
	before = m.reconnects.Load()
	longSleep()
	m.freshAt.Store(time.Now().UnixNano())
	if client.Wake(true) {
		t.Fatal("Wake redialled a carrier fresh since the sleep")
	}
	if n := reconnectsAfter(before, 0); n != 0 {
		t.Fatalf("%d reconnects for a carrier fresh since the sleep", n)
	}

	// Freshness that lands between Wake and the supervisor: redialAfterSleep checks again.
	longSleep()
	if !m.staleAfterSleep() {
		t.Fatal("a carrier older than a long sleep is not stale")
	}
	m.freshAt.Store(time.Now().UnixNano())
	if m.staleAfterSleep() {
		t.Fatal("the supervisor would replace a carrier fresh since the sleep")
	}
	client.Wake(false)

	// A network switch after the sleep (no proof the relay kept the session) does not spare the stale carrier;
	// with the switch on: exactly one reconnect.
	before = m.reconnects.Load()
	longSleep()
	m.noteChange()
	if !client.Wake(true) {
		t.Fatal("Wake(true) after a long sleep did not redial")
	}
	if n := reconnectsAfter(before, 1); n != 1 {
		t.Fatalf("%d reconnects for one wake", n)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
}

// TestIdleKeepersHoldRelaySession (R4): with the idle-keeper switch on, an idle tunnel past the ramp keeps its
// carrier through more than two relay session idle timeouts (the relay counts only WireGuard frames), with no
// reconnect, and still carries traffic afterwards.
func TestIdleKeepersHoldRelaySession(t *testing.T) {
	if testing.Short() {
		t.Skip("70 s")
	}
	savedIdle, savedMin, savedMax := innerIdleAfter, idleRampMin, idleRampMax
	innerIdleAfter, idleRampMin, idleRampMax = 500*time.Millisecond, time.Second, 2*time.Second
	t.Cleanup(func() { innerIdleAfter, idleRampMin, idleRampMax = savedIdle, savedMin, savedMax })
	EnableIdleKeepers(true)
	t.Cleanup(func() { EnableIdleKeepers(false) })
	const relayIdle = 30 * time.Second
	env := itestStart(t, cuventransport.RelayConfig{IdleTimeout: relayIdle}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cfg := env.cfg
	cfg.Obfuscation = cover.Balanced
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	before, carrier := client.mgr.reconnects.Load(), client.mgr.current.Load()
	time.Sleep(2*relayIdle + 5*time.Second)
	if !client.obf.stretched.Load() {
		t.Fatal("the keepers never stretched")
	}
	if n := client.mgr.reconnects.Load() - before; n != 0 || client.mgr.current.Load() != carrier {
		t.Fatalf("%d reconnects (carrier replaced %v) while idle with stretched keepers", n, client.mgr.current.Load() != carrier)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
}

// TestIdleRampSurvivesRekeys (R4's probe): an idle tunnel with the idle-keeper switch on spans two WireGuard rekeys
// (~120 s each) with a single idle ramp; before the fix each rekey ended it and a new one began.
//
// It takes 5 minutes, which would push the package past go test's default 10 min timeout under -race: it runs with
// CUVEN_LONG=1, like R4's 60 s flaky-link cells (CUVEN_R4FLAKY).
func TestIdleRampSurvivesRekeys(t *testing.T) {
	if os.Getenv("CUVEN_LONG") == "" {
		t.Skip("5 min: set CUVEN_LONG=1")
	}
	savedIdle, savedMin, savedMax := innerIdleAfter, idleRampMin, idleRampMax
	innerIdleAfter, idleRampMin, idleRampMax = 500*time.Millisecond, time.Second, 2*time.Second
	t.Cleanup(func() { innerIdleAfter, idleRampMin, idleRampMax = savedIdle, savedMin, savedMax })
	EnableIdleKeepers(true)
	t.Cleanup(func() { EnableIdleKeepers(false) })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Minute)
	defer cancel()
	cfg := env.cfg
	cfg.Obfuscation = cover.Balanced
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	before, _ := lastHandshake(client.device)
	time.Sleep(5 * time.Minute)
	after, _ := lastHandshake(client.device)
	if after == before {
		t.Fatal("no rekey in 5 idle minutes: the probe tests nothing")
	}
	if n := client.obf.ramps.Load(); n != 1 || !client.obf.stretched.Load() {
		t.Fatalf("%d idle ramps (stretched %v) across rekeys in one idle period", n, client.obf.stretched.Load())
	}
}
