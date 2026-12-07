package wg

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

func testInitiation(b byte) []byte {
	msg := bytes.Repeat([]byte{b}, wgInitiationSize)
	binary.LittleEndian.PutUint32(msg, 1)
	return msg
}

func TestOpeningSchedulerDefaultsToToday(t *testing.T) {
	var nilSched *openingScheduler
	if p := nilSched.plan(CarrierHTTPS3, "r"); p.Initiation != nil || p.StartupCover != cover.StartupPeriod {
		t.Fatalf("nil plan %+v", p)
	}
	off := newOpeningScheduler(false, nil)
	off.grant("r", true)
	if off.hold(testInitiation(1)) {
		t.Fatal("switch off holds")
	}
	if p := off.plan(CarrierHTTPS3, "r"); p.Initiation != nil {
		t.Fatal("switch off coalesces")
	}
}

func TestOpeningSchedulerCoalescesOnlyToGrantingRelays(t *testing.T) {
	// The remembered-relays mode: first contact off.
	saved := coalesceFirstContact
	coalesceFirstContact = false
	t.Cleanup(func() { coalesceFirstContact = saved })
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	o := newOpeningScheduler(true, func() time.Time { return now })
	if o.hold(coverKeepaliveMessage()) || o.hold(testInitiation(1)[:100]) {
		t.Fatal("held something that is not an initiation")
	}
	if !o.hold(testInitiation(1)) || !o.hold(testInitiation(2)) {
		t.Fatal("initiation not held")
	}
	if p := o.plan(CarrierHTTPS3, "old-relay"); p.Initiation != nil {
		t.Fatal("coalesced to a relay that never granted cw")
	}
	o.grant("r", true)
	if p := o.plan(CarrierUDP, "r"); p.Initiation != nil {
		t.Fatal("coalesced on raw UDP")
	}
	p := o.plan(CarrierTCP, "r")
	if !bytes.Equal(p.Initiation, testInitiation(2)) {
		t.Fatal("not the latest initiation")
	}
	if p := o.plan(CarrierHTTPS3, "r"); p.Initiation != nil {
		t.Fatal("initiation sent twice")
	}
	o.hold(testInitiation(3))
	now = now.Add(openingHoldMax + time.Millisecond)
	if p := o.plan(CarrierHTTPS3, "r"); p.Initiation != nil {
		t.Fatal("stale initiation sent")
	}
	o.grant("r", false)
	o.hold(testInitiation(4))
	if p := o.plan(CarrierHTTPS3, "r"); p.Initiation != nil {
		t.Fatal("relay that withdrew cw still coalesced")
	}
	for i := range 3 * maxCoalescingRelays {
		o.grant(string(rune('a'+i)), true)
	}
	if len(o.grants.granted) != maxCoalescingRelays || len(o.grants.order) != maxCoalescingRelays {
		t.Fatalf("remembered %d relays", len(o.grants.granted))
	}
}

func TestMorphPlan(t *testing.T) {
	if p, err := newMorphPlan(nil, nil, ""); p != nil || err == nil {
		t.Fatal("morph without a template")
	}
	if (&FlightTemplate{Records: []FlightRecord{{Up: true, Size: 0}}}).Validate() == nil ||
		(&FlightTemplate{Records: make([]FlightRecord, maxFlightRecords+1)}).Validate() == nil ||
		(&FlightTemplate{Records: []FlightRecord{{Size: 5}}, MaxExtra: maxMorphExtra + 1}).Validate() == nil {
		t.Fatal("invalid template accepted")
	}
	tmpl := &FlightTemplate{MaxExtra: 50, Records: []FlightRecord{
		{Up: true, Size: 600}, {Up: false, Size: 4000}, {Up: true, Size: 120}, {Up: false, Size: 1400},
	}}
	if a, b := flightVariation([]byte("pin"), "a.example"), flightVariation([]byte("pin"), "b.example"); a == b || a < 900 || a > 1100 {
		t.Fatalf("variation %d %d", a, b)
	}
	p, err := newMorphPlan(tmpl, []byte("pin"), "relay.example")
	if err != nil {
		t.Fatal(err)
	}
	v := p.variation
	sent := []struct {
		up         bool
		size, want int
	}{
		{true, 500, 600 * v / 1000},    // Padded up to the template (within 50 % of 500).
		{false, 3000, 4000 * v / 1000}, // Within 50 % of 3500.
		{true, 200, 200},               // Larger than the template: unchanged.
		{false, 100, 100},              // The budget is spent: unchanged.
		{true, 50, 50},                 // Past the template: unchanged.
	}
	base := 0
	for i, s := range sent {
		got := p.Next(s.up, s.size)
		if got < s.size || got != s.want {
			t.Fatalf("record %d: %d, want %d", i, got, s.want)
		}
		base += s.size
	}
	if p.Added() > base*tmpl.MaxExtra/100 {
		t.Fatalf("added %d over a budget of %d", p.Added(), base*tmpl.MaxExtra/100)
	}
}

// TestNoteFeatures: only a relay that sent its negotiation header teaches the grant memory; an older relay without
// it (the compatibility matrix's) is never remembered as refusing, so first-contact coalescing to it goes on.
func TestNoteFeatures(t *testing.T) {
	o := newOpeningScheduler(true, nil)
	o.noteFeatures("old", cuventransport.RelayFeatures{})               // no header
	o.noteFeatures("old2", cuventransport.RelayFeatures{Present: true}) // a header from before WP-NEG
	refusing := cuventransport.RelayFeatures{Present: true, X: cuventransport.RelayExtras{Present: true}}
	o.noteFeatures("off", refusing)
	granting := refusing
	granting.X.Granted = cuventransport.NegSetOf(cuventransport.NegCW)
	o.noteFeatures("on", granting)
	for relay, want := range map[string][2]bool{"old": {false, false}, "old2": {false, false}, "off": {false, true}, "on": {true, false}} {
		if got := [2]bool{o.granted(relay), o.refused(relay)}; got != want {
			t.Errorf("%s: granted, refused = %v, want %v", relay, got, want)
		}
	}
	o.hold(testInitiation(1))
	if p := o.plan(CarrierHTTPS3, "off"); p.Initiation != nil {
		t.Fatal("coalesced to a relay that left cw out")
	}
	if p := o.plan(CarrierHTTPS3, "old"); p.Initiation == nil {
		t.Fatal("an old relay lost first-contact coalescing")
	}
}

// TestRefusedRelayRecovers (R4): a relay recorded as refusing cw (its operator turned -coalesced-handshake off)
// is coalesced to again once a later header grants it, in both first-contact and remembered-relays modes.
func TestRefusedRelayRecovers(t *testing.T) {
	saved := coalesceFirstContact
	t.Cleanup(func() { coalesceFirstContact = saved })
	refusing := cuventransport.RelayFeatures{Present: true, X: cuventransport.RelayExtras{Present: true}}
	granting := refusing
	granting.X.Granted = cuventransport.NegSetOf(cuventransport.NegCW)
	for _, first := range []bool{true, false} {
		coalesceFirstContact = first
		o := newOpeningScheduler(true, nil)
		o.noteFeatures("r", granting)
		o.noteFeatures("r", refusing)
		o.hold(testInitiation(1))
		if p := o.plan(CarrierHTTPS3, "r"); p.Initiation != nil {
			t.Fatalf("first contact %v: coalesced to a relay that turned cw off", first)
		}
		o.noteFeatures("r", granting)
		o.hold(testInitiation(2)) // Fresh, so the check below does not depend on the refused plan leaving the first.
		if o.refused("r") || !o.granted("r") {
			t.Fatalf("first contact %v: granted, refused = %v, %v after the relay granted again", first, o.granted("r"), o.refused("r"))
		}
		if p := o.plan(CarrierHTTPS3, "r"); p.Initiation == nil {
			t.Fatalf("first contact %v: a relay that turned cw back on is not coalesced to", first)
		}
	}
}
