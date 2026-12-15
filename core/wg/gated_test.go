package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestSmartGatedHeld: 智能's gated reliable carriage is held: off by default and not a built-in (CUVEN_LAB_OFF has
// no name for it); the lab's opt-in turns it on. Only Config.ReliableGated asks rcg, never beside rc.
func TestSmartGatedHeld(t *testing.T) {
	t.Cleanup(func() { EnableSmartGatedCarriage(false) })
	applyBuiltins("")
	if SmartGatedCarriage() || LabSwitches()["wg.smart-rcg"] != "false" {
		t.Fatal("smart-rcg is on by default; it is held")
	}
	if _, builtin := builtinSwitches["smart-rcg"]; builtin {
		t.Fatal("smart-rcg is still a built-in switch")
	}
	EnableSmartGatedCarriage(true)
	if !SmartGatedCarriage() || LabSwitches()["wg.smart-rcg"] != "true" {
		t.Fatal("the opt-in did not turn smart-rcg on")
	}
	ask := func(cfg Config) cuventransport.NegSet {
		return quicFeatures(cfg, TunnelCCBBR1, cuventransport.ClientFeatures{}).Bits
	}
	if ask(Config{}).Has(cuventransport.NegRCG) {
		t.Error("rcg asked without ReliableGated")
	}
	if got := ask(Config{ReliableGated: true, LossRepair: true}); !got.Has(cuventransport.NegRCG) || !got.Has(cuventransport.NegFEC) || got.Has(cuventransport.NegRC) {
		t.Errorf("ReliableGated asked %v, want rcg and fec without rc", got)
	}
	if got := ask(Config{ReliableGated: true, ReliableDownload: true}); got.Has(cuventransport.NegRCG) || !got.Has(cuventransport.NegRC) {
		t.Errorf("ReliableGated with ReliableDownload asked %v, want rc alone", got)
	}
}

// TestSmartGatedCarrier: with rcg granted the carrier gates its upload and changes nothing else (no reliable
// carriage, no hidden loss, no loss-tolerant controller), loss repair stays granted, and packets cross in both
// directions on a clean path and on a lossy one, on DATAGRAMs: the gate starts open and a few packets are no backlog.
// (The gate's own decisions: internal/gatemeter's tests, and romecc's TestGateSimAppLimitedAndBulk with the real
// senders.) A relay that does not offer rcg leaves the carrier as it was.
func TestSmartGatedCarrier(t *testing.T) {
	for _, offer := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		bits := cuventransport.NegSetOf(cuventransport.NegFEC)
		if offer {
			bits = bits.With(cuventransport.NegRCG).With(cuventransport.NegRC)
		}
		env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{Offer: bits}},
			cuventransport.HTTPS3Options{MaxCoverLevel: 2})
		cfg := env.cfg
		cfg.Carriers = []Carrier{CarrierHTTPS3}
		cfg.ReliableGated, cfg.LossRepair = true, true
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
		granted := client.RelayGranted()
		if granted.Has(cuventransport.NegRCG) != offer || granted.Has(cuventransport.NegRC) || !granted.Has(cuventransport.NegFEC) {
			t.Fatalf("offer rcg %v: granted %v, want fec, rcg only when offered, never rc", offer, granted)
		}
		carrier, ok := client.mgr.current.Load().conn.(*https3Carrier)
		if !ok {
			t.Fatal("carrier is not HTTPS/3")
		}
		if carrier.gated != offer || carrier.reliable || carrier.lossHidden || carrier.trm != nil {
			t.Fatalf("offer rcg %v: gated %v, reliable %v, lossHidden %v, loss-tolerant uplink %v", offer, carrier.gated,
				carrier.reliable, carrier.lossHidden, carrier.trm != nil)
		}
		// The gate starts open: a few packets on a clean path never touch the stream, granted or not.
		if sent := carrier.capsules.Load(); sent != 0 {
			t.Fatalf("offer rcg %v: %d upload capsules after the first round trip, want none", offer, sent)
		}
		// On a lossy path too, a sender that is not backlogged stays on DATAGRAMs (the round trip retries a loss).
		env.quic.delay.Store(int64(10 * time.Millisecond))
		env.quic.loss.Store(30_000) // 3 %
		for range 5 {
			eventuallyRoundTrip(t, ctx, client, env.server.tun, 900)
		}
	}
}
