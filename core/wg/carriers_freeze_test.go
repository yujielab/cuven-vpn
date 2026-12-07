package wg

import (
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// statsCarrier is a carrier of a given kind whose stats report bytesReceived.
type statsCarrier struct {
	fixedLimitCarrier
	k        Carrier
	received uint64
}

func (c *statsCarrier) kind() Carrier       { return c.k }
func (c *statsCarrier) stats() carrierStats { return carrierStats{bytesReceived: c.received} }

var (
	frozenAddr = netip.MustParseAddr("192.0.2.10")
	otherAddr  = netip.MustParseAddr("192.0.2.11")
)

// The rule's memory: three freezes within 10 minutes, or freezes on two carrier kinds, mark the address likely
// blocked for an hour; freezes older than the window do not count; clearFreezes forgets them; other addresses and
// networks are untouched.
func TestFreezeMemory(t *testing.T) {
	var m carrierMemory
	t0 := time.Unix(10000, 0)
	if m.noteFreeze("wifi", frozenAddr, CarrierHTTPS3, t0) || m.noteFreeze("wifi", frozenAddr, CarrierHTTPS3, t0.Add(time.Minute)) {
		t.Fatal("two QUIC freezes marked the address blocked")
	}
	if !m.frozen("wifi", frozenAddr, t0.Add(2*time.Minute)) || m.frozen("wifi", otherAddr, t0) || m.frozen("lte", frozenAddr, t0) {
		t.Fatal("frozen is not per network and address")
	}
	if !m.noteFreeze("wifi", frozenAddr, CarrierHTTPS3, t0.Add(2*time.Minute)) {
		t.Fatal("a third freeze within 10 minutes did not mark it blocked")
	}
	if !m.blocked("wifi", frozenAddr, t0.Add(61*time.Minute)) || m.blocked("wifi", frozenAddr, t0.Add(63*time.Minute)) {
		t.Fatal("the mark does not last exactly an hour from the last freeze")
	}
	// Two kinds are enough; stale freezes are not.
	var k carrierMemory
	k.noteFreeze("wifi", frozenAddr, CarrierHTTPS3, t0)
	if k.noteFreeze("wifi", frozenAddr, CarrierHTTPS3, t0.Add(11*time.Minute)) {
		t.Fatal("a freeze outside the window counted")
	}
	if !k.noteFreeze("wifi", frozenAddr, CarrierTCP, t0.Add(12*time.Minute)) {
		t.Fatal("freezes on QUIC and TCP did not mark it blocked")
	}
	k.clearFreezes("wifi", frozenAddr)
	if k.blocked("wifi", frozenAddr, t0.Add(13*time.Minute)) || k.frozen("wifi", frozenAddr, t0.Add(13*time.Minute)) {
		t.Fatal("clearFreezes left the record")
	}
}

// The rule on the manager: a young authorized carrier stalling after a freeze's worth of bytes counts; one stalling
// outside the byte band or when old does not; QUIC and TCP freezes mark the relay address blocked
// (ServerIPLikelyBlocked); the next race tries the other address first; a sustained connection clears the mark.
func TestIPFreezeRule(t *testing.T) {
	m := newTestManager()
	m.endpoint = netip.AddrPortFrom(frozenAddr, 443)
	tun := &Tunnel{mgr: m}
	hint := netpath.Hint{}
	carrier := func(kind Carrier, received uint64, age time.Duration) *activeCarrier {
		return &activeCarrier{conn: &statsCarrier{k: kind, received: received}, installed: time.Now().Add(-age), path: hint}
	}
	now := time.Now()
	m.noteStall(carrier(CarrierHTTPS3, 4<<10, 2*time.Second), now)   // too few bytes: an ordinary stall
	m.noteStall(carrier(CarrierHTTPS3, 18<<10, 30*time.Second), now) // too old
	if m.caches.memory.frozen(hint.Key(), frozenAddr, now) {
		t.Fatal("a stall outside the freeze pattern counted")
	}
	m.noteStall(carrier(CarrierHTTPS3, 18<<10, 2*time.Second), now)
	if tun.ServerIPLikelyBlocked() {
		t.Fatal("one freeze marked the address blocked")
	}
	order := m.freezeOrder(hint.Key(), []netip.AddrPort{netip.AddrPortFrom(frozenAddr, 443), netip.AddrPortFrom(otherAddr, 443)})
	if order[0].Addr() != otherAddr {
		t.Fatalf("after a freeze the frozen address is still tried first: %v", order)
	}
	m.noteStall(carrier(CarrierTCP, 17<<10, 3*time.Second), now)
	if !tun.ServerIPLikelyBlocked() {
		t.Fatal("QUIC and TCP freezes did not mark the address blocked")
	}
	// A sustained connection now carrying traffic clears the mark.
	m.current.Store(carrier(CarrierTCP, 200<<10, 20*time.Second))
	if tun.ServerIPLikelyBlocked() || m.caches.memory.frozen(hint.Key(), frozenAddr, time.Now()) {
		t.Fatal("a sustained connection did not clear the mark")
	}
}
