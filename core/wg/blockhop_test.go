package wg

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func hopExtras(ports cuventransport.PortRange, prefix string) cuventransport.RelayExtras {
	x := cuventransport.RelayExtras{Present: true, Granted: cuventransport.NegSetOf(cuventransport.NegHop), HopPorts: ports}
	copy(x.HopSecret[:], "a relay-wide secret for one day!")
	if prefix != "" {
		x.V6Prefix = netip.MustParsePrefix(prefix)
	}
	return x
}

func counter() func() uint32 {
	var i uint32
	return func() uint32 { i++; return i }
}

// TestPlanHopTargets: the order of a race, and its bounds.
func TestPlanHopTargets(t *testing.T) {
	current := ap("192.0.2.1:443")
	other, third := ap("192.0.2.9:443"), ap("192.0.2.10:443")
	ports := cuventransport.PortRange{First: 20000, Last: 20099}

	// No hop grant, one address: only today's migration, so no race is run.
	if got := planHopTargets(current, current, cuventransport.RelayExtras{}, []netip.AddrPort{current}, counter()); len(got) != 1 || got[0] != current {
		t.Fatalf("no grant, one address: %v", got)
	}
	// Another address without a grant: the address in use first, then the other.
	got := planHopTargets(current, current, cuventransport.RelayExtras{}, []netip.AddrPort{current, other}, counter())
	if len(got) != 2 || got[0] != current || got[1] != other {
		t.Fatalf("two addresses: %v", got)
	}
	// A port range alone: two different hop ports of the same address, inside the range, never the port in use.
	got = planHopTargets(current, current, hopExtras(ports, ""), []netip.AddrPort{current}, counter())
	if len(got) != 3 || got[0] != current || got[1] == got[2] {
		t.Fatalf("port range: %v", got)
	}
	for _, g := range got[1:] {
		if g.Addr() != current.Addr() || g.Port() < ports.First || g.Port() > ports.Last {
			t.Fatalf("hop port target %v outside %v", g, ports)
		}
	}
	// A port range and other addresses: one hop port, then an address; never more than hopRacers.
	got = planHopTargets(current, current, hopExtras(ports, ""), []netip.AddrPort{current, other, third}, counter())
	if len(got) != hopRacers || got[0] != current || got[1].Addr() != current.Addr() || got[2] != other {
		t.Fatalf("ports and addresses: %v", got)
	}
	// A hop range that is only the port in use offers nothing.
	one := cuventransport.PortRange{First: 443, Last: 443}
	if got := planHopTargets(current, current, hopExtras(one, ""), []netip.AddrPort{current}, counter()); len(got) != 1 {
		t.Fatalf("a range of the port in use: %v", got)
	}
	// Another family is never a target: quic-go's socket options follow the dialed family.
	six := ap("[2a01:db9:1:2::1]:443")
	if got := planHopTargets(current, current, hopExtras(ports, "2a01:db9:1:2::/64"), []netip.AddrPort{current, six}, counter()); len(got) != 3 {
		t.Fatalf("an IPv4 connection got an IPv6 target: %v", got)
	} else {
		for _, g := range got {
			if !g.Addr().Is4() {
				t.Fatalf("an IPv4 connection got %v", g)
			}
		}
	}
	// On IPv6 with a routed /64: a hop address inside the prefix, on the dialed port.
	got = planHopTargets(six, six, hopExtras(cuventransport.PortRange{}, "2a01:db9:1:2::/64"), []netip.AddrPort{six}, counter())
	if len(got) != 2 || !netip.MustParsePrefix("2a01:db9:1:2::/64").Contains(got[1].Addr()) || got[1].Port() != 443 || got[1] == six {
		t.Fatalf("/64 hop: %v", got)
	}
	// A hop without the grant bit (an item a relay sent without granting hop) is ignored.
	x := hopExtras(ports, "")
	x.Granted = 0
	if got := planHopTargets(current, current, x, []netip.AddrPort{current}, counter()); len(got) != 1 {
		t.Fatalf("ungranted hop items were used: %v", got)
	}
	// After a hop to a port, the port in use comes first and the dialed port may be a target again.
	hopped := ap("192.0.2.1:20007")
	got = planHopTargets(hopped, current, hopExtras(ports, ""), []netip.AddrPort{current}, counter())
	if got[0] != hopped {
		t.Fatalf("after a hop: %v", got)
	}
}

// TestBlockHopOffIsInert: with the switches off the client asks for nothing new, the stall handler races nothing,
// the reconnect's order is untouched and a terminated send does not arm the watchdog.
func TestBlockHopOffIsInert(t *testing.T) {
	EnableBlockHop(false)
	EnableTermWatch(false)
	f := blockHopFeatures(cuventransport.ClientFeatures{})
	if f.Bits.Has(cuventransport.NegHop) {
		t.Fatal("hop asked for with the switch off")
	}
	a, b := ap("192.0.2.1:443"), ap("192.0.2.9:443")
	m := newCarrierManager("relay.example:443", []netip.AddrPort{a, b}, netpath.Hint{}, NewSessionCaches(), healthConfig{})
	if hopped, raced := m.blockHopStall(context.Background(), &activeCarrier{}); hopped || raced {
		t.Fatal("a race with the switch off")
	}
	EnableBlockHopEarly(true) // without EnableBlockHop it does nothing
	moved := m.blockHopSuspect(context.Background())
	EnableBlockHopEarly(false)
	if moved || ReadBlockHopStats().EarlyRaces != 0 {
		t.Fatal("a race at suspicion with the reactive hop off")
	}
	if m.stalled.Load() != nil {
		t.Fatal("a stalled address was recorded with the switch off")
	}
	m.stalled.Store(&stalledEndpoint{endpoint: a, at: time.Now()})
	if got := m.stalledLast([]netip.AddrPort{a, b}); got[0] != a {
		t.Fatalf("order changed with the switch off: %v", got)
	}
	before := m.watchdog.Armed()
	m.noteTermSend()
	if m.watchdog.Armed() != before {
		t.Fatal("a terminated send armed the watchdog with the switch off")
	}
}

// TestBlockHopOn: the feature bit, the stalled address's place in the reconnect's order and its expiry, and the
// terminated send arming the watchdog.
func TestBlockHopOn(t *testing.T) {
	EnableBlockHop(true)
	EnableTermWatch(true)
	defer EnableBlockHop(false)
	defer EnableTermWatch(false)
	if f := blockHopFeatures(cuventransport.ClientFeatures{}); !f.Bits.Has(cuventransport.NegHop) {
		t.Fatal("hop not asked for")
	}
	a, b, c := ap("192.0.2.1:443"), ap("192.0.2.9:443"), ap("192.0.2.10:443")
	m := newCarrierManager("relay.example:443", []netip.AddrPort{a, b, c}, netpath.Hint{}, NewSessionCaches(), healthConfig{})
	if !m.hasOtherAddress() {
		t.Fatal("three addresses, none other")
	}
	m.stalled.Store(&stalledEndpoint{endpoint: a, at: time.Now()})
	got := m.stalledLast([]netip.AddrPort{a, b, c})
	if len(got) != 3 || got[0] != b || got[1] != c || got[2] != a {
		t.Fatalf("stalled address not last: %v", got)
	}
	// An address that is not a candidate is not invented; one candidate is left alone.
	if got := m.stalledLast([]netip.AddrPort{b, c}); len(got) != 2 || got[0] != b {
		t.Fatalf("order without the stalled address: %v", got)
	}
	if got := m.stalledLast([]netip.AddrPort{a}); len(got) != 1 || got[0] != a {
		t.Fatalf("a single candidate: %v", got)
	}
	m.stalled.Store(&stalledEndpoint{endpoint: a, at: time.Now().Add(-2 * stalledFor)})
	if got := m.stalledLast([]netip.AddrPort{a, b, c}); got[0] != a {
		t.Fatalf("an old stall still reorders: %v", got)
	}
	// A carrier that is not HTTPS/3 races nothing, but its address is remembered for the reconnect.
	m.stalled.Store(nil)
	if hopped, raced := m.blockHopStall(context.Background(), &activeCarrier{}); hopped || raced {
		t.Fatal("a race without an HTTPS/3 carrier")
	}
	if st := m.stalled.Load(); st == nil || st.endpoint != a {
		t.Fatalf("stalled address not recorded: %+v", st)
	}
	single := newCarrierManager("192.0.2.1:443", []netip.AddrPort{a}, netpath.Hint{}, NewSessionCaches(), healthConfig{})
	if single.hasOtherAddress() {
		t.Fatal("one address, another found")
	}
	if single.watchdog.Armed() {
		t.Fatal("armed before any send")
	}
	single.noteTermSend()
	if !single.watchdog.Armed() {
		t.Fatal("a terminated send did not arm the watchdog")
	}
}
