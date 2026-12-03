package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestIntegrationCoalescing (DESIGN15 I2b, DESIGN19 REL-1a): with 握手合并 on, on each HTTPS carrier,
//   - the client asks for cw and a relay offering it grants it;
//   - the first tunnel, to a relay not yet seen granting cw, does not coalesce, and still does not wait out
//     WireGuard's 5 s retransmission: the held initiation goes right after authorization;
//   - the next tunnel to that relay carries the initiation in its request flight, and the handshake completes.
func TestIntegrationCoalescing(t *testing.T) {
	t.Cleanup(func() { EnableCoalescing(false) })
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
			processGrants = &grantMemory{granted: map[string]struct{}{}}
			t.Cleanup(func() { processGrants = saved })
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{carrier}
			for i, wantCoalesced := range []bool{false, true} {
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

// TestIntegrationCoalescingOffRelay: a relay that does not offer cw is never coalesced to, and the tunnel works.
func TestIntegrationCoalescingOffRelay(t *testing.T) {
	t.Cleanup(func() { EnableCoalescing(false) })
	EnableCoalescing(true)
	saved := processGrants
	processGrants = &grantMemory{granted: map[string]struct{}{}}
	t.Cleanup(func() { processGrants = saved })
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	before := coalescedFlights.Load()
	for range 2 {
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
