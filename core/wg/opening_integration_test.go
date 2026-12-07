package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// spaceOpens waits out wireguard-go's handshake flood protection: the test server drops an initiation from the
// same peer (every test tunnel reuses one client key) within 50 ms of the previous one.
func spaceOpens() { time.Sleep(100 * time.Millisecond) }

// TestIntegrationCoalescing (DESIGN15 I2b, DESIGN19 REL-1a): with 握手合并 on, on each HTTPS carrier,
//   - the client asks for cw and a relay offering it grants it;
//   - the first tunnel, to a relay not yet seen granting cw, does not coalesce, and still does not wait out
//     WireGuard's 5 s retransmission: the held initiation goes right after authorization;
//   - the next tunnel to that relay carries the initiation in its request flight, and the handshake completes.
func TestIntegrationCoalescing(t *testing.T) {
	// The remembered-relays mode (first contact off), which the grant memory serves.
	savedFirst := coalesceFirstContact
	coalesceFirstContact = false
	t.Cleanup(func() { EnableCoalescing(false); coalesceFirstContact = savedFirst })
	EnableCoalescing(true)
	offer := cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegCW)}
	for _, test := range []struct {
		name    string
		carrier Carrier
		h2lite  bool
	}{{"https3", CarrierHTTPS3, false}, {"tcp", CarrierTCP, false}, {"tcp-h2lite", CarrierTCP, true}} {
		carrier := test.carrier
		t.Run(test.name, func(t *testing.T) {
			tcpCarrierH2lite.Store(test.h2lite)
			t.Cleanup(func() { tcpCarrierH2lite.Store(false) })
			saved := processGrants
			processGrants = newGrantMemory()
			t.Cleanup(func() { processGrants = saved })
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{carrier}
			for i, wantCoalesced := range []bool{false, true} {
				spaceOpens()
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				before := coalescedFlights.Load()
				start := time.Now()
				client := itestOpen(t, ctx, cfg, itestHealth())
				took := time.Since(start)
				assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
				if got := coalescedFlights.Load() - before; (got > 0) != wantCoalesced {
					t.Fatalf("tunnel %d: %d coalesced flights, want coalescing %v", i, got, wantCoalesced)
				}
				if !client.RelayGranted().Has(cuventransport.NegCW) {
					t.Fatalf("tunnel %d: cw not granted (%v)", i, client.RelayGranted())
				}
				if took > 3*time.Second {
					t.Fatalf("tunnel %d took %v: the held initiation waited for WireGuard's retransmission", i, took)
				}
				itestOpenUntilEnd(t, client)
				client.Close()
				cancel()
			}
		})
	}
}

// TestIntegrationCoalescingOffRelay: in the remembered-relays mode a relay that does not offer cw is never
// coalesced to, and the tunnel works.
func TestIntegrationCoalescingOffRelay(t *testing.T) {
	savedFirst := coalesceFirstContact
	coalesceFirstContact = false
	t.Cleanup(func() { EnableCoalescing(false); coalesceFirstContact = savedFirst })
	EnableCoalescing(true)
	saved := processGrants
	processGrants = newGrantMemory()
	t.Cleanup(func() { processGrants = saved })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	before := coalescedFlights.Load()
	for range 2 {
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		start := time.Now()
		client := itestOpen(t, ctx, env.cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("took %v", took)
		}
		client.Close()
		cancel()
	}
	if coalescedFlights.Load() != before {
		t.Fatal("coalesced to a relay that never granted cw")
	}
}

// TestIntegrationCoalescingFallback: a coalesced HTTPS/3 flight the relay refuses without reading its body gives
// the initiation back, so the TCP carrier that wins next completes the handshake at once (before the fix, WireGuard's
// retransmission came after the relay had closed the TCP session for silence, and Open failed after 16 s).
func TestIntegrationCoalescingFallback(t *testing.T) {
	t.Cleanup(func() { EnableCoalescing(false); coalesceTestFail = nil })
	EnableCoalescing(true)
	saved := processGrants
	processGrants = newGrantMemory()
	t.Cleanup(func() { processGrants = saved })
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
		Offer: cuventransport.NegSetOf(cuventransport.NegCW)}}, cuventransport.HTTPS3Options{})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3, CarrierTCP}
	// Learn the grant on both carriers' paths.
	for _, carriers := range [][]Carrier{{CarrierHTTPS3}, {CarrierTCP}} {
		c := cfg
		c.Carriers = carriers
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		itestOpen(t, ctx, c, itestHealth()).Close()
		cancel()
	}
	coalesceTestFail = func(kind Carrier) bool { return kind == CarrierHTTPS3 }
	spaceOpens()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	client := itestOpen(t, ctx, cfg, itestHealth())
	if took := time.Since(start); took > 3*time.Second || client.Carrier() != "tcp" {
		t.Fatalf("opened on %s after %v", client.Carrier(), took)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
}

// TestIntegrationCoalescingObfuscated: with 流量混淆 (the obfuscation owns the keepalives, so adding the peer starts no
// handshake), the initiation still rides in the flight.
func TestIntegrationCoalescingObfuscated(t *testing.T) {
	t.Cleanup(func() { EnableCoalescing(false) })
	EnableCoalescing(true)
	saved := processGrants
	processGrants = newGrantMemory()
	t.Cleanup(func() { processGrants = saved })
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
		Offer: cuventransport.NegSetOf(cuventransport.NegCW)}}, cuventransport.HTTPS3Options{})
	cfg := env.cfg
	cfg.Carriers, cfg.Obfuscation = []Carrier{CarrierHTTPS3}, 1
	for range 2 {
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		before := coalescedFlights.Load()
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		if got := coalescedFlights.Load() - before; got == 0 {
			t.Fatal("no coalesced flight with 流量混淆")
		}
		client.Close()
		cancel()
	}
}

// TestIntegrationCoalescingInFlight: the initiation is in the request flight, not sent after the response: at a
// 200 ms round trip a coalesced HTTPS/3 open completes the handshake within about two round trips (QUIC handshake,
// request), where a third round trip would put it past 2.6.
func TestIntegrationCoalescingInFlight(t *testing.T) {
	if testing.Short() {
		t.Skip("about 3 s of delayed opens")
	}
	t.Cleanup(func() { EnableCoalescing(false) })
	EnableCoalescing(true)
	saved := processGrants
	processGrants = newGrantMemory()
	t.Cleanup(func() { processGrants = saved })
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
		Offer: cuventransport.NegSetOf(cuventransport.NegCW)}}, cuventransport.HTTPS3Options{})
	const oneWay = 100 * time.Millisecond
	proxy := startDelayProxy(t, env.cfg.Endpoint, oneWay)
	cfg := env.cfg
	cfg.Endpoint, cfg.Carriers = proxy.addr, []Carrier{CarrierHTTPS3}
	var took time.Duration
	for range 2 { // The first open teaches the grant.
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		start := time.Now()
		client := itestOpen(t, ctx, cfg, itestHealth())
		took = time.Since(start)
		client.Close()
		cancel()
	}
	if limit := 2*oneWay*2 + 2*oneWay*6/10; took > limit {
		t.Fatalf("coalesced open took %v, want under %v (two round trips and slack)", took, limit)
	}
}

// TestIntegrationCoalescingOff: with the switch off the client does not ask for cw (a relay offering it grants
// nothing) and no flight carries an initiation.
func TestIntegrationCoalescingOff(t *testing.T) {
	EnableCoalescing(false)
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
		Offer: cuventransport.NegSetOf(cuventransport.NegCW)}}, cuventransport.HTTPS3Options{})
	before := coalescedFlights.Load()
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		cfg := env.cfg
		cfg.Carriers = []Carrier{carrier}
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		client := itestOpen(t, ctx, cfg, itestHealth())
		if client.RelayGranted().Has(cuventransport.NegCW) {
			t.Fatalf("%v: cw granted with the switch off", carrier)
		}
		client.Close()
		cancel()
	}
	if coalescedFlights.Load() != before {
		t.Fatal("a flight carried an initiation with the switch off")
	}
}

// TestIntegrationCoalescingFirstContact: by default (coalesceFirstContact, after the old-relay matrix) the first
// tunnel to a relay coalesces, even to one that does not offer cw. Each carrier is a first contact here (a fresh
// grant memory): the relay's answer would otherwise teach the client that it leaves cw out.
func TestIntegrationCoalescingFirstContact(t *testing.T) {
	t.Cleanup(func() { EnableCoalescing(false) })
	EnableCoalescing(true)
	saved := processGrants
	t.Cleanup(func() { processGrants = saved })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		processGrants = newGrantMemory()
		cfg := env.cfg
		cfg.Carriers = []Carrier{carrier}
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		before := coalescedFlights.Load()
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		if coalescedFlights.Load() == before {
			t.Fatalf("%v: first contact not coalesced", carrier)
		}
		client.Close()
		cancel()
	}
}

// TestIntegrationCoalescingRespectsRelayOff: the relay operator's -coalesced-handshake off is a real switch. In the
// default first-contact mode the first tunnel coalesces (the relay is unknown); its negotiation header leaves cw
// out, the client remembers that, and later tunnels to it never coalesce.
func TestIntegrationCoalescingRespectsRelayOff(t *testing.T) {
	t.Cleanup(func() { EnableCoalescing(false) })
	EnableCoalescing(true)
	saved := processGrants
	processGrants = newGrantMemory()
	t.Cleanup(func() { processGrants = saved })
	// A relay offering only something else: it sends its negotiation header, without cw.
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
		Offer: cuventransport.NegSetOf(cuventransport.NegPQR)}}, cuventransport.HTTPS3Options{})
	for i, wantCoalesced := range []bool{true, false, false} {
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		before := coalescedFlights.Load()
		client := itestOpen(t, ctx, env.cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		if got := coalescedFlights.Load() - before; (got > 0) != wantCoalesced {
			t.Fatalf("tunnel %d: %d coalesced flights, want coalescing %v", i, got, wantCoalesced)
		}
		client.Close()
		cancel()
	}
}

// TestIntegrationCoalescingOffDoesNotRecordRefusal (review): a tunnel with 握手合并 off asks for no cw, so the relay's
// header grants none; that must not be remembered as the relay refusing, or turning the switch on would skip the
// next connection's coalescing.
func TestIntegrationCoalescingOffDoesNotRecordRefusal(t *testing.T) {
	t.Cleanup(func() { EnableCoalescing(false) })
	saved := processGrants
	processGrants = newGrantMemory()
	t.Cleanup(func() { processGrants = saved })
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
		Offer: cuventransport.NegSetOf(cuventransport.NegCW)}}, cuventransport.HTTPS3Options{})
	for i, on := range []bool{false, true} {
		EnableCoalescing(on)
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		before := coalescedFlights.Load()
		client := itestOpen(t, ctx, env.cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		if got := coalescedFlights.Load() - before; (got > 0) != on {
			t.Fatalf("tunnel %d (switch %v): %d coalesced flights", i, on, got)
		}
		client.Close()
		cancel()
	}
}
