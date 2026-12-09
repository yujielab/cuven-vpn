package wg

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestAlternatesLearnedInTunnel pins M6's delivery: a profile with no alternates (a device that has never
// connected; codes carry none) learns them from the relay inside the tunnel on its first connect, reports them for
// the app to store, and fails over to them in the same session when the primary is blackholed.
func TestAlternatesLearnedInTunnel(t *testing.T) {
	withAlternates(t, true)
	e := newAltEnv(t)
	cfg := e.cfg
	cfg.AlternateEndpoints = nil
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	learned, ok := client.LearnedAlternates()
	if !ok || !slices.Equal(learned, []string{e.a2.String()}) {
		t.Fatalf("learned %v (%v), want [%v]", learned, ok, e.a2)
	}
	e.drain()
	e.p1.Block()
	if _, ok := e.recover(ctx, client, time.Now(), 45*time.Second); !ok {
		t.Fatalf("no recovery on the learned alternate (in use %v)", e.inUse(client))
	}
	if got := e.inUse(client); got != e.a2 {
		t.Fatalf("recovered on %v, want the learned alternate %v", got, e.a2)
	}
}

// TestAlternatesRefreshedInTunnel: every authorized carrier refreshes the list. A relay that withdraws its
// alternates (the operator dropped them) leaves the device with none: the stored list from the profile is replaced,
// the app is told to store the empty list, and a block of the primary is never answered by dialing the old alternate.
func TestAlternatesRefreshedInTunnel(t *testing.T) {
	withAlternates(t, true)
	e := newAltEnv(t)
	e.relayAlternates.Store(&[cuventransport.MaxRelayAlternates]netip.AddrPort{})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, e.cfg) // the profile still holds a2, stored after an earlier connect
	assertPacketRoundTrip(t, ctx, client, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	learned, ok := client.LearnedAlternates()
	if !ok || len(learned) != 0 {
		t.Fatalf("learned %v (%v), want an empty list", learned, ok)
	}
	if got := client.mgr.alt.addresses(); len(got) != 0 {
		t.Fatalf("alternates in use %v after the relay withdrew them", got)
	}
	e.p1.Block()
	time.Sleep(4 * time.Second)
	if n := client.mgr.alt.probes.Load(); n != 0 {
		t.Fatalf("the withdrawn alternate was dialed %d times", n)
	}
}

// TestAlternatesScopeRule: an alternate never repeats a primary address, and one whose loopback scope differs from
// the primary's is dropped (a profile or relay cannot point a client at its own host's services).
func TestAlternatesScopeRule(t *testing.T) {
	var s alternateState
	s.primaries = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.10:443")}
	got := s.set([]netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.10:443"), netip.MustParseAddrPort("127.0.0.1:443"),
		netip.MustParseAddrPort("[::1]:443"), netip.MustParseAddrPort("198.51.100.7:443"),
		netip.MustParseAddrPort("198.51.100.7:443"),
	})
	if want := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:443")}; !slices.Equal(got, want) {
		t.Fatalf("kept %v, want %v", got, want)
	}
}
