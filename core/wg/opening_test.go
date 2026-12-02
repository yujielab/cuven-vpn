package wg

import (
	"bytes"
	"encoding/binary"
	"testing"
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
	if len(o.granted) != maxCoalescingRelays || len(o.order) != maxCoalescingRelays {
		t.Fatalf("remembered %d relays", len(o.granted))
	}
}
