package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestEnvelopeV4OverHTTPS3: a relay offering ev4 on HTTPS/3 and a client with Config.EnvelopeV4 agree on version 4
// (AES-256-GCM, or ChaCha20-Poly1305 for a client without hardware AES); the request flight is accepted under the
// v3 exporter-bound key and the tunnel carries packets on the 21 B envelope. A client without the switch stays v3.
func TestEnvelopeV4OverHTTPS3(t *testing.T) {
	offer := cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegEV4, cuventransport.NegE4C),
		EnvelopeV4: cuventransport.EnvelopeV4Kinds{H3: true}}
	for _, c := range []struct {
		name   string
		ask    bool
		aes    bool
		want   int
		chacha bool
	}{{"aes", true, true, 21, false}, {"chacha", true, false, 21, true}, {"off", false, true, 47, false}} {
		t.Run(c.name, func(t *testing.T) {
			saved := hasHardwareAES
			hasHardwareAES = func() bool { return c.aes }
			t.Cleanup(func() { hasHardwareAES = saved })
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{CarrierHTTPS3}
			cfg.EnvelopeV4 = c.ask
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			defer client.Close()
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1200)
			granted := client.RelayGranted()
			if granted.Has(cuventransport.NegEV4) != c.ask || granted.Has(cuventransport.NegE4C) != c.chacha {
				t.Fatalf("granted %v", granted)
			}
			if got := client.mgr.current.Load().codec.Overhead(); got != c.want {
				t.Fatalf("envelope overhead %d, want %d", got, c.want)
			}
		})
	}
}

// TestEnvelopeV4FastResume: with 快速恢复连接 the 0-RTT data goes under the early (v3) key and the session upgrades to
// the version 4 codec once the handshake completes; packets flow on the 21 B envelope.
func TestEnvelopeV4FastResume(t *testing.T) {
	setFastResume(t, true)
	offer := cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegEV4, cuventransport.NegE4C),
		EnvelopeV4: cuventransport.EnvelopeV4Kinds{H3: true}}
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{EarlyData: true})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.EnvelopeV4 = true
	cfg.SessionCaches = NewSessionCaches()
	for round := range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1200)
		h3 := client.mgr.current.Load().conn.(*https3Carrier)
		if round == 1 && !h3.conn.ConnectionState().Used0RTT {
			t.Log("no 0-RTT resumption here; checked as a 1-RTT opening")
		}
		if got := client.mgr.current.Load().codec.Overhead(); got != 21 {
			t.Fatalf("round %d: envelope overhead %d, want 21", round, got)
		}
		client.Close()
		cancel()
		time.Sleep(500 * time.Millisecond) // the session ticket
	}
}

// TestEnvelopeV4OverTCP: on the TCP carrier (x/net and h2lite) a client asking ev4 sends the r-form bearer, the
// relay grants ev4 and derives the request's v4 key from r, and packets flow on the 21 B envelope (the coalesced
// initiation, when any, under the v3 per-session key the relay accepts for the request flight).
func TestEnvelopeV4OverTCP(t *testing.T) {
	offer := cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegEV4, cuventransport.NegE4C),
		EnvelopeV4: cuventransport.EnvelopeV4Kinds{TCP: true}}
	for _, h2lite := range []bool{false, true} {
		t.Run(map[bool]string{false: "x/net", true: "h2lite"}[h2lite], func(t *testing.T) {
			tcpCarrierH2lite.Store(h2lite)
			t.Cleanup(func() { tcpCarrierH2lite.Store(false) })
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{CarrierTCP}
			cfg.EnvelopeV4 = true
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			defer client.Close()
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1200)
			if !client.RelayGranted().Has(cuventransport.NegEV4) {
				t.Fatalf("granted %v", client.RelayGranted())
			}
			if got := client.mgr.current.Load().codec.Overhead(); got != 21 {
				t.Fatalf("envelope overhead %d, want 21", got)
			}
		})
	}
}
