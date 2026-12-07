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
	noteEV4(relay, cuventransport.ParseRelayHeaders(nil, ask), true) // a response without the header grants nothing
	if tcpFeatures(ask, relay).Bits.Has(cuventransport.NegEV4) {
		t.Fatal("a relay that granted nothing became known")
	}
	granted := cuventransport.RelayFeatures{Present: true,
		X: cuventransport.RelayExtras{Present: true, Granted: cuventransport.NegSetOf(cuventransport.NegEV4)}}
	if !granted.Granted(cuventransport.NegEV4) {
		t.Fatal("the fixture does not grant ev4")
	}
	noteEV4(relay, granted, true)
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

// TestEV4MemoryForgets (R3): a known relay is forgotten when a carrier that asked ev4 is answered with a negotiation
// header without it (a rollback, or ev4 no longer offered), or by forgetEV4 (a TCP request with the r-form failed);
// a response without the header, or a carrier that did not ask, changes nothing.
func TestEV4MemoryForgets(t *testing.T) {
	saved := processEV4
	t.Cleanup(func() { processEV4 = saved })
	processEV4 = newGrantMemory()
	ask := cuventransport.ClientFeatures{Negotiates: true, Bits: cuventransport.NegSetOf(cuventransport.NegEV4)}
	const relay = "relay-b|192.0.2.1:443"
	granted := cuventransport.RelayFeatures{Present: true,
		X: cuventransport.RelayExtras{Present: true, Granted: cuventransport.NegSetOf(cuventransport.NegEV4)}}
	without := cuventransport.RelayFeatures{Present: true, X: cuventransport.RelayExtras{Present: true}}
	known := func() bool { return tcpFeatures(ask, relay).Bits.Has(cuventransport.NegEV4) }
	noteEV4(relay, granted, true)
	noteEV4(relay, cuventransport.RelayFeatures{}, true) // no header: an older relay says nothing
	noteEV4(relay, without, false)                       // did not ask
	if !known() {
		t.Fatal("forgotten without an answer that leaves ev4 out")
	}
	noteEV4(relay, without, true)
	if known() {
		t.Fatal("a header without ev4 to a carrier that asked it did not forget the relay")
	}
	noteEV4(relay, granted, true)
	forgetEV4(relay)
	if known() || len(processEV4.order) != 0 {
		t.Fatal("forgetEV4 left the relay")
	}
}
