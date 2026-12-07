package wg

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestTCPNoRFormToUnknownRelay (the release interop smoke): the TCP carrier asks ev4, and so sends the r-form bearer,
// only toward a relay that already granted ev4 on some carrier; on first contact it asks neither ev4 nor e4c, so a
// relay from before ENVELOPE-V4 (v0.2.0) gets the v3 bearer it knows.
func TestTCPNoRFormToUnknownRelay(t *testing.T) {
	saved := processEV4
	t.Cleanup(func() { processEV4 = saved })
	processEV4 = newGrantMemory()
	ask := cuventransport.ClientFeatures{Negotiates: true,
		Bits: cuventransport.NegSetOf(cuventransport.NegEV4, cuventransport.NegE4C, cuventransport.NegSpl)}
	const relay = "relay-a|192.0.2.1:443"
	if got := tcpFeatures(ask, relay).Bits; got.Has(cuventransport.NegEV4) || got.Has(cuventransport.NegE4C) ||
		!got.Has(cuventransport.NegSpl) {
		t.Fatalf("first contact asks %v: ev4/e4c must go, the rest stay", got)
	}
	noteEV4(relay, cuventransport.ParseRelayHeaders(nil, ask)) // a response without the header grants nothing
	if tcpFeatures(ask, relay).Bits.Has(cuventransport.NegEV4) {
		t.Fatal("a relay that granted nothing became known")
	}
	granted := cuventransport.RelayFeatures{Present: true,
		X: cuventransport.RelayExtras{Present: true, Granted: cuventransport.NegSetOf(cuventransport.NegEV4)}}
	if !granted.Granted(cuventransport.NegEV4) {
		t.Fatal("the fixture does not grant ev4")
	}
	noteEV4(relay, granted)
	if got := tcpFeatures(ask, relay).Bits; !got.Has(cuventransport.NegEV4) || !got.Has(cuventransport.NegE4C) {
		t.Fatalf("a relay that granted ev4 is asked %v", got)
	}
	if tcpFeatures(ask, "relay-a|192.0.2.2:443").Bits.Has(cuventransport.NegEV4) {
		t.Fatal("another address of the same relay is not known")
	}
	if plain := (cuventransport.ClientFeatures{Bits: cuventransport.NegSetOf(cuventransport.NegSpl)}); tcpFeatures(plain,
		"x").Bits != plain.Bits {
		t.Fatal("a client that asks no ev4 is changed")
	}
}
