package wg

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// fastResumeOptions dials env's relay with one profile's caches.
func fastResumeOptions(env *itestEnv, caches *SessionCaches) https3Options {
	return https3Options{
		endpoint:     env.endpoint,
		authority:    env.cfg.Endpoint,
		serverName:   testServerName,
		roots:        env.roots,
		relayKey:     env.relayKey,
		idleTimeout:  time.Minute,
		sessionCache: caches.quicTLS,
		tokenStore:   caches.tokens,
		persona:      caches.persona,
	}
}

func setFastResume(t *testing.T, on bool) {
	saved := FastResume()
	SetFastResume(on)
	t.Cleanup(func() { SetFastResume(saved) })
}

// connectProbed runs both phases with a probe and waits for its acknowledgment. It reports whether phase 1 took
// the 0-RTT path and whether the connection used 0-RTT.
func connectProbed(t *testing.T, opts https3Options) (carrier *https3Carrier, early, used0RTT bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	early = pending.early
	token := make([]byte, cuventransport.TokenSize)
	token[0] = 0xa5
	conn, codec, err := pending.authorizeWithProbe(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	carrier = conn.(*https3Carrier)
	t.Cleanup(func() { carrier.Close() })
	if early && carrier.conn.ConnectionState().Used0RTT && !codec.Upgraded() {
		t.Fatal("an early session kept the early codec after the handshake")
	}
	acked := make(chan bool, 1)
	go func() {
		for {
			packet, err := conn.readPacket()
			if err != nil {
				acked <- false
				return
			}
			if kind, payload, err := codec.Open(cuventransport.ServerToClient, packet); err == nil &&
				kind == cuventransport.ProbeAck {
				acked <- bytes.Equal(payload, token)
				return
			}
		}
	}()
	select {
	case ok := <-acked:
		if !ok {
			t.Fatal("no matching probe acknowledgment")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the relay never acknowledged the probe")
	}
	return carrier, early, carrier.conn.ConnectionState().Used0RTT
}

// awaitTicket waits until the profile holds a ticket other than old (a ticket allows early data once) and the
// relay's remembered SETTINGS. It returns the ticket.
func awaitTicket(t *testing.T, opts https3Options, old *tls.ClientSessionState) *tls.ClientSessionState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := opts.persona.early.get(earlyKey(opts, testServerName))
		if ticket, ok := opts.sessionCache.Get(testServerName); ok && ticket != nil && ticket != old && s != nil {
			return ticket
		}
		if time.Now().After(deadline) {
			t.Fatal("no new ticket or remembered SETTINGS after a connection")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 快速恢复连接: the first connection is today's; the next, to a relay with -early-data, sends the request and the
// probe as 0-RTT data with the early form and codec, and the relay acknowledges the probe.
func TestHTTPS3FastResume(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	opts := fastResumeOptions(env, NewSessionCaches())
	first, early, used := connectProbed(t, opts)
	if early || used {
		t.Fatalf("a cold connection took 0-RTT (early %v, used %v)", early, used)
	}
	ticket := awaitTicket(t, opts, nil)
	first.Close()
	for i := range 3 { // each resumption uses a fresh ticket and nonce
		carrier, early, used := connectProbed(t, opts)
		if !early || !used {
			t.Fatalf("resumption %d: early %v, used 0-RTT %v", i, early, used)
		}
		ticket = awaitTicket(t, opts, ticket)
		carrier.Close()
	}
	// A ticket already used for early data is refused 0-RTT by the relay: the request is redone in 1-RTT on the
	// same connection, and the carrier comes up.
	opts.sessionCache.Put(testServerName, ticket)
	if _, early, used := connectProbed(t, opts); !early || !used {
		t.Fatalf("the latest ticket: early %v, used 0-RTT %v", early, used)
	}
	awaitTicket(t, opts, ticket) // that connection's own new ticket, which must not overwrite the reused one
	opts.sessionCache.Put(testServerName, ticket)
	if carrier, early, used := connectProbed(t, opts); !early || used {
		t.Fatalf("a ticket reused for early data: early %v, used 0-RTT %v (want a 1-RTT redo)", early, used)
	} else {
		carrier.Close()
	}
}

// Without the switch, or against a relay without -early-data, nothing changes: no 0-RTT.
func TestHTTPS3FastResumeOff(t *testing.T) {
	for _, tc := range []struct {
		name         string
		switchOn     bool
		relayAccepts bool
		wantRemember bool
	}{
		{"switch off", false, true, false},
		{"relay without -early-data", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setFastResume(t, tc.switchOn)
			env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: tc.relayAccepts})
			opts := fastResumeOptions(env, NewSessionCaches())
			var lastConn uint64
			for range 2 {
				carrier, early, used := connectProbed(t, opts)
				if early || used {
					t.Fatalf("0-RTT: early %v, used %v", early, used)
				}
				if c := carrier.uplinkCCStatus().Conn; c == 0 || c == lastConn {
					t.Fatalf("UplinkCCStatus.Conn %d after %d", c, lastConn)
				} else {
					lastConn = c
				}
				time.Sleep(50 * time.Millisecond) // the ticket
				carrier.Close()
			}
			if s := opts.persona.early.get(earlyKey(opts, testServerName)); (s != nil) != tc.wantRemember {
				t.Fatalf("remembered SETTINGS: %v", s)
			}
		})
	}
}

// With the QUIC persona on, 快速恢复连接 has no effect: the persona's TLS driver never gives 0-RTT keys (quic-go
// patches 7/16), so the dial is today's, even with the relay's SETTINGS remembered and a relay accepting 0-RTT.
func TestHTTPS3FastResumeNotWithPersona(t *testing.T) {
	setFastResume(t, true)
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() { chrometls.SetQUICPersona(false); chrometls.UsePersona(nil) })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	caches := NewSessionCaches()
	opts := fastResumeOptions(env, caches)
	opts.persona.early.put(earlyKey(opts, testServerName), "", &http3.Settings{EnableExtendedConnect: true, EnableDatagrams: true}, 0)
	for range 3 {
		carrier, early, used := connectProbed(t, opts)
		if early || used {
			t.Fatalf("0-RTT with the persona: early %v, used %v", early, used)
		}
		time.Sleep(50 * time.Millisecond) // a ticket, if any
		carrier.Close()
	}
}

// The liveness bound: with 0-RTT keys phase 1 returns at once, so a path that died since the last connection must
// fail the carrier within the race's head start (max(300 ms, 3 × the last smoothed RTT)), as the race would have
// started TCP by then, not after the authorization timeout.
func TestHTTPS3FastResumeDeadPath(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	opts := fastResumeOptions(env, NewSessionCaches())
	carrier, _, _ := connectProbed(t, opts)
	awaitTicket(t, opts, nil)
	carrier.Close()
	env.quic.blocked.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !pending.early {
		t.Fatal("no 0-RTT keys")
	}
	start := time.Now()
	if conn, _, err := pending.authorize(ctx); err == nil {
		conn.Close()
		t.Fatal("authorized over a dead path")
	}
	if took := time.Since(start); took > minHeadStart+700*time.Millisecond {
		t.Fatalf("a dead path failed after %v", took)
	}
}

// The opening scheduler never coalesces the WireGuard initiation into a 0-RTT request flight (R3, R4), and leaves it
// held for a 1-RTT opening.
func TestOpeningNeverCoalescesInto0RTT(t *testing.T) {
	// The rule without 0-RTT initiation (SetEarlyInitiation(false)); with it, the initiation rides 0-RTT.
	SetEarlyInitiation(false)
	t.Cleanup(func() { SetEarlyInitiation(false) })
	o := newOpeningScheduler(true, nil)
	o.grant("relay", true)
	initiation := make([]byte, wgInitiationSize)
	initiation[0] = 1
	if !o.hold(initiation) {
		t.Fatal("initiation not held")
	}
	if p := o.planFor(CarrierHTTPS3, "relay", true); p.Initiation != nil {
		t.Fatal("an initiation in a 0-RTT request flight")
	}
	if p := o.planFor(CarrierHTTPS3, "relay", false); p.Initiation == nil {
		t.Fatal("the held initiation was consumed by the 0-RTT opening")
	}
}

// A resumed handshake slower than the liveness bound (here a path much slower than the last one, as after a network
// change) fails with errEarlyLate and forgets the relay's remembered state, so the race redials cold instead of
// taking QUIC for impaired (app's review of 快速恢复连接).
func TestHTTPS3FastResumeLateForgets(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	opts := fastResumeOptions(env, NewSessionCaches())
	carrier, _, _ := connectProbed(t, opts)
	awaitTicket(t, opts, nil)
	carrier.Close()
	env.quic.delay.Store(int64(400 * time.Millisecond)) // 800 ms RTT against a bound of max(300 ms, 3 × loopback)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !pending.early {
		t.Fatal("no 0-RTT keys")
	}
	if conn, _, err := pending.authorize(ctx); err == nil {
		conn.Close()
		t.Fatal("authorized past the liveness bound")
	} else if !errors.Is(err, errEarlyLate) {
		t.Fatalf("error %v, want errEarlyLate", err)
	}
	if s := opts.persona.early.get(earlyKey(opts, testServerName)); s != nil {
		t.Fatal("the relay's SETTINGS are still remembered: the redial would be early again")
	}
	cold, err := dialHTTPS3(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cold.early {
		t.Fatal("the redial took 0-RTT")
	}
	cold.abandon()
}

// Lead decisions on app's and R3's reviews: the liveness bound is per (relay, network). On a network without a
// sample it is the race's head start: a new network within it resumes with 0-RTT; one slower than it loses 0-RTT once
// (errEarlyLate, then a cold redial), never waiting for QUIC's own timeout.
func TestHTTPS3FastResumeNewNetwork(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	opts := fastResumeOptions(env, NewSessionCaches())
	wifi := netpath.Hint{Available: true, Type: netpath.InterfaceWiFi, Name: "en0"}
	cellular := netpath.Hint{Available: true, Type: netpath.InterfaceCellular, Name: "pdp_ip0"}
	opts.hint = wifi
	env.quic.delay.Store(int64(20 * time.Millisecond))
	carrier, _, _ := connectProbed(t, opts)
	ticket := awaitTicket(t, opts, nil)
	carrier.Close()
	key := earlyKey(opts, testServerName)
	if bound, ok := opts.persona.early.liveness(key, wifi.Key()); !ok || bound != minHeadStart {
		t.Fatalf("Wi-Fi bound %v, %v", bound, ok)
	}
	if _, ok := opts.persona.early.liveness(key, cellular.Key()); ok {
		t.Fatal("a bound for a network never used")
	}
	// Cellular within the head start (100 ms RTT): 0-RTT.
	opts.hint = cellular
	opts.headStart = func() time.Duration { return minHeadStart }
	env.quic.delay.Store(int64(50 * time.Millisecond))
	carrier, early, used := connectProbed(t, opts)
	if !early || !used {
		t.Fatalf("cellular resumption: early %v, used 0-RTT %v", early, used)
	}
	ticket = awaitTicket(t, opts, ticket)
	carrier.Close()
	if bound, ok := opts.persona.early.liveness(key, cellular.Key()); !ok || bound < minHeadStart {
		t.Fatalf("cellular bound after its connection: %v, %v", bound, ok)
	}
	// Another new network slower than the head start (400 ms RTT): the early attempt ends at the head start.
	opts.hint = netpath.Hint{Available: true, Type: netpath.InterfaceWired, Name: "en5"}
	env.quic.delay.Store(int64(200 * time.Millisecond))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !pending.early {
		t.Fatal("no 0-RTT keys")
	}
	start := time.Now()
	if conn, _, err := pending.authorize(ctx); err == nil {
		conn.Close()
		t.Fatal("authorized past the head start")
	} else if !errors.Is(err, errEarlyLate) {
		t.Fatalf("error %v, want errEarlyLate", err)
	}
	if took := time.Since(start); took > minHeadStart+700*time.Millisecond {
		t.Fatalf("the early attempt ended after %v", took)
	}
	// The cold redial, as the race reruns it, never dials early.
	cold, err := dialHTTPS3(withoutEarly(ctx), opts)
	if err != nil {
		t.Fatal(err)
	}
	if cold.early {
		t.Fatal("an early dial inside the cold rerun")
	}
	cold.abandon()
}

// R3's case: 快速恢复连接 on a new network whose UDP is blocked connects over TCP about a head start after the dial,
// as with the switch off, not after QUIC's own handshake timeout.
func TestFastResumeNewNetworkUDPBlocked(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	cfg := env.cfg
	cfg.SessionCaches = NewSessionCaches()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	first := itestOpen(t, ctx, cfg, itestHealth())
	if first.Carrier() != "https3" {
		t.Fatalf("first carrier %q", first.Carrier())
	}
	key := earlyKey(https3Options{authority: cfg.Endpoint, cacheScope: endpointScope(netip.MustParseAddrPort(cfg.Endpoint))}, testServerName)
	deadline := time.Now().Add(5 * time.Second)
	for cfg.SessionCaches.persona.early.get(key) == nil {
		if time.Now().After(deadline) {
			t.Fatal("no remembered SETTINGS after the first connect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // the ticket
	first.Close()
	// The sample belongs to another network (as after Wi-Fi), so this one has none.
	m := cfg.SessionCaches.persona.early
	m.mu.Lock()
	m.relay[key] = earlyRelay{srtt: map[string]time.Duration{"1/en0": time.Millisecond}}
	m.mu.Unlock()
	env.quic.blocked.Store(true)
	start := time.Now()
	second := itestOpen(t, ctx, cfg, itestHealth())
	took := time.Since(start)
	if second.Carrier() != "tcp" {
		t.Fatalf("carrier %q, want tcp", second.Carrier())
	}
	if limit := minHeadStart*5/4 + time.Second; took > limit+time.Second { // two head starts at most: early, then the cold race
		t.Fatalf("connected over TCP after %v (limit about %v)", took, limit)
	}
	t.Logf("connected over TCP after %v", took)
}

// earlyMemory keeps an RTT sample per network, bounded, and forgetting the relay forgets all of them.
func TestEarlyMemoryPerNetwork(t *testing.T) {
	m := newEarlyMemory()
	s := &http3.Settings{EnableExtendedConnect: true, EnableDatagrams: true}
	m.put("relay", "wifi", s, 40*time.Millisecond)
	m.put("relay", "cell", s, 350*time.Millisecond)
	if b, ok := m.liveness("relay", "wifi"); !ok || b != minHeadStart {
		t.Fatalf("wifi %v %v", b, ok)
	}
	if b, ok := m.liveness("relay", "cell"); !ok || b != 1050*time.Millisecond {
		t.Fatalf("cell %v %v", b, ok)
	}
	if _, ok := m.liveness("relay", "wired"); ok {
		t.Fatal("a bound without a sample")
	}
	for i := range 2 * maxRememberedNetworks {
		m.put("relay", fmt.Sprint("n", i), s, time.Millisecond)
	}
	if n := len(m.relay["relay"].srtt); n > maxRememberedNetworks {
		t.Fatalf("%d networks remembered", n)
	}
	m.forget("relay")
	if m.get("relay") != nil {
		t.Fatal("SETTINGS after forget")
	}
	if _, ok := m.liveness("relay", "cell"); ok {
		t.Fatal("a bound after forget")
	}
}

// The race (carriers_race.go) after an early miss: with only HTTPS/3 allowed, a resumed connect whose handshake
// misses the bound on its network reconnects with an ordinary 1-RTT QUIC dial instead of failing, and the network is
// not marked QUIC-impaired.
func TestFastResumeMissReconnectsOverQUIC(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.SessionCaches = NewSessionCaches()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	first := itestOpen(t, ctx, cfg, itestHealth())
	deadline := time.Now().Add(5 * time.Second)
	for cfg.SessionCaches.persona.early.get(earlyKey(https3Options{authority: cfg.Endpoint, cacheScope: endpointScope(netip.MustParseAddrPort(cfg.Endpoint))}, testServerName)) == nil {
		if time.Now().After(deadline) {
			t.Fatal("no remembered SETTINGS after the first connect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // the ticket
	first.Close()
	env.quic.delay.Store(int64(200 * time.Millisecond)) // 400 ms RTT on the same network: past its 300 ms bound
	second := itestOpen(t, ctx, cfg, itestHealth())
	if carrier := second.Carrier(); carrier != "https3" {
		t.Fatalf("carrier %q, want https3", carrier)
	}
	if cfg.SessionCaches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatal("an early miss marked the network QUIC-impaired")
	}
	assertPacketRoundTrip(t, ctx, second, env.server.tun, itestClient, itestServer, 600)
}

// TestFastResumeWithCoalescing (merge with REL-1b): with 快速恢复连接 and 握手合并 both on, a resumed connection's
// 0-RTT request flight carries no initiation, and the initiation is not lost either: the WireGuard handshake
// completes at once, not after wireguard-go's 5 s retransmission.
func TestFastResumeWithCoalescing(t *testing.T) {
	setFastResume(t, true)
	EnableCoalescing(true)
	t.Cleanup(func() { EnableCoalescing(false) })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	cfg := env.cfg
	cfg.SessionCaches = NewSessionCaches()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	first := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, first, env.server.tun, itestClient, itestServer, 1280)
	time.Sleep(500 * time.Millisecond) // the session ticket
	first.Close()
	spaceOpens()
	before := coalescedFlights.Load()
	start := time.Now()
	second := itestOpen(t, ctx, cfg, itestHealth())
	took := time.Since(start)
	h3, ok := second.mgr.current.Load().conn.(*https3Carrier)
	if !ok || !h3.conn.ConnectionState().Used0RTT {
		t.Skip("the second connection did not resume with 0-RTT")
	}
	if n := coalescedFlights.Load() - before; n != 0 {
		t.Fatalf("%d coalesced flights in a 0-RTT opening", n)
	}
	if took > 2*time.Second {
		t.Fatalf("open took %v: the held initiation waited for a retransmission", took)
	}
	assertPacketRoundTrip(t, ctx, second, env.server.tun, itestClient, itestServer, 1280)
}

// TestEarlyPendingWithInitiationGoes1RTT (hs): a dial holding 0-RTT keys that is handed an initiation anyway sends a
// 1-RTT request after the handshake, carrying it: success, no 0-RTT data, never a dropped initiation.
func TestEarlyPendingWithInitiationGoes1RTT(t *testing.T) {
	// The rule without 0-RTT initiation (SetEarlyInitiation(false)); with it, the initiation rides 0-RTT.
	SetEarlyInitiation(false)
	t.Cleanup(func() { SetEarlyInitiation(false) })
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	opts := fastResumeOptions(env, NewSessionCaches())
	first, _, _ := connectProbed(t, opts)
	awaitTicket(t, opts, nil)
	first.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !pending.zeroRTT() {
		t.Skip("the dial did not hold 0-RTT keys")
	}
	initiation := make([]byte, wgInitiationSize)
	initiation[0] = 1
	conn, codec, err := pending.authorizeCoalesced(ctx, make([]byte, cuventransport.TokenSize), initiation)
	if err != nil {
		t.Fatalf("a coalesced request on an early dial failed: %v", err)
	}
	carrier := conn.(*https3Carrier)
	defer carrier.Close()
	// The 0-RTT path's codec is the early form upgraded after the handshake; the 1-RTT path's is exporter-bound from
	// the start.
	if codec.Upgraded() {
		t.Fatal("the request with an initiation went out on the 0-RTT path")
	}
}
