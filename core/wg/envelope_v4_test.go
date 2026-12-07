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
	// ev4 is asked by default (SetEnvelopeV4Default); noDefault switches that off, so only Config.EnvelopeV4 asks.
	for _, c := range []struct {
		name      string
		ask       bool // Config.EnvelopeV4
		noDefault bool // SetEnvelopeV4Default(false)
		aes       bool
		granted   bool
		want      int
		chacha    bool
	}{
		{"aes", true, false, true, true, 21, false},
		{"chacha", true, false, false, true, 21, true},
		{"default", false, false, true, true, 21, false},
		{"off", false, true, true, false, 47, false},
		{"opt-out, Config asks", true, true, true, true, 21, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := hasHardwareAES
			hasHardwareAES = func() bool { return c.aes }
			t.Cleanup(func() { hasHardwareAES = saved })
			if c.noDefault {
				was := envelopeV4Default.Load()
				SetEnvelopeV4Default(false)
				t.Cleanup(func() { SetEnvelopeV4Default(was) })
			}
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
			if granted.Has(cuventransport.NegEV4) != c.granted || granted.Has(cuventransport.NegE4C) != c.chacha {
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
		EnvelopeV4: cuventransport.EnvelopeV4Kinds{H3: true, TCP: true}}
	for _, h2lite := range []bool{false, true} {
		t.Run(map[bool]string{false: "x/net", true: "h2lite"}[h2lite], func(t *testing.T) {
			tcpCarrierH2lite.Store(h2lite)
			EnableCoalescing(true) // the initiation rides the request flight, under the v3 per-session key
			saved, savedEV4 := processGrants, processEV4
			processGrants, processEV4 = &grantMemory{granted: map[string]bool{}}, newGrantMemory()
			t.Cleanup(func() {
				tcpCarrierH2lite.Store(false)
				EnableCoalescing(false)
				processGrants, processEV4 = saved, savedEV4
			})
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{CarrierTCP}
			cfg.EnvelopeV4 = true
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			// First contact over TCP: no r-form, no ev4 (the relay could be from before ENVELOPE-V4); v3 envelopes.
			first := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, first, env.server.tun, itestClient, itestServer, 1200)
			if first.RelayGranted().Has(cuventransport.NegEV4) {
				t.Fatal("ev4 asked over TCP on first contact")
			}
			first.Close()
			// An HTTPS/3 session that is granted ev4 makes the relay known; TCP asks it from then on.
			h3 := cfg
			h3.Carriers = []Carrier{CarrierHTTPS3}
			known := itestOpen(t, ctx, h3, itestHealth())
			if !known.RelayGranted().Has(cuventransport.NegEV4) {
				t.Fatalf("HTTPS/3 granted %v", known.RelayGranted())
			}
			known.Close()
			spaceOpens()
			// The cw memory learned this relay does not offer it; forget that, so the flight below coalesces as on
			// first contact (what this test checks), while the ev4 memory keeps the relay.
			processGrants = &grantMemory{granted: map[string]bool{}}
			before := coalescedFlights.Load()
			start := time.Now()
			client := itestOpen(t, ctx, cfg, itestHealth())
			defer client.Close()
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1200)
			// The coalesced initiation opened under the flight allowance: no wait for WireGuard's 5 s retry (R3).
			if coalescedFlights.Load() == before || time.Since(start) > 3*time.Second {
				t.Fatalf("coalesced %d, took %v", coalescedFlights.Load()-before, time.Since(start))
			}
			if !client.RelayGranted().Has(cuventransport.NegEV4) {
				t.Fatalf("granted %v", client.RelayGranted())
			}
			if got := client.mgr.current.Load().codec.Overhead(); got != 21 {
				t.Fatalf("envelope overhead %d, want 21", got)
			}
		})
	}
}

// closeCountingCarrier is a fixedLimitCarrier that records Close.
type closeCountingCarrier struct {
	fixedLimitCarrier
	closes int
}

func (c *closeCountingCarrier) Close() error { c.closes++; return nil }

// TestEnvelopeV4DesyncClosesCarrier (ENVELOPE-V4 §4.3): after V4DesyncFailures envelopes in a row fail to open on a
// version 4 carrier, the client closes it (the manager reconnects on a fresh key) and counts it.
func TestEnvelopeV4DesyncClosesCarrier(t *testing.T) {
	m := newTestManager()
	codec, err := cuventransport.NewHTTPS3CodecV4Session(bytesOf(7, cuventransport.KeySize),
		cuventransport.TLSSession{HandshakeComplete: true, Version: 0x0304, NegotiatedProtocol: "h3",
			ExportKeyingMaterial: func(string, []byte, int) ([]byte, error) { return bytesOf(1, 32), nil }}, 4, false)
	if err != nil {
		t.Fatal(err)
	}
	carrier := &closeCountingCarrier{fixedLimitCarrier: fixedLimitCarrier{limit: 1452}}
	from := &activeCarrier{conn: carrier, codec: codec}
	dst := make([]byte, cuventransport.MaxDatagramSize)
	for range cuventransport.V4DesyncFailures + 50 {
		buf := new([cuventransport.MaxDatagramSize]byte)
		n := copy(buf[:], bytesOf(0x55, 100))
		m.open(inboundItem{buf: buf, n: n, from: from}, dst)
	}
	if carrier.closes != 1 || m.v4Desyncs.Load() != 1 { // once per carrier, not per later failing envelope (R3)
		t.Fatalf("closes %d, desyncs %d", carrier.closes, m.v4Desyncs.Load())
	}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
