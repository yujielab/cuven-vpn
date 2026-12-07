package wg

import (
	"bytes"
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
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
		s, _ := opts.persona.early.get(earlyKey(opts, testServerName))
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
			if s, _ := opts.persona.early.get(earlyKey(opts, testServerName)); (s != nil) != tc.wantRemember {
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
	opts.persona.early.put(earlyKey(opts, testServerName), &http3.Settings{EnableExtendedConnect: true, EnableDatagrams: true}, 0)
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
