package wg

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// TestResolveAndMergeDNSHardening (R18 stealth / IP-block area 2): a reconnect's re-resolution of the primary
// endpoint must MERGE, never replace, so a poisoned, empty or hanging DNS answer cannot drop the pinned alternate
// or the last-known-good address (lead re-check (3)). resolveAndMerge is the seam connectAnyOn uses.
func TestResolveAndMergeDNSHardening(t *testing.T) {
	good := netip.MustParseAddrPort("203.0.113.10:443") // last-known-good (resolved before)
	pinned := netip.MustParseAddrPort("198.51.100.7:443")
	poison := netip.MustParseAddrPort("192.0.2.66:443") // attacker address a poisoned lookup returns

	newMgr := func() *carrierManager {
		return &carrierManager{
			endpointSpec: "relay.test:443",
			pinned:       []netip.AddrPort{pinned},
			endpoints:    []netip.AddrPort{good, pinned},
		}
	}
	has := func(set []netip.AddrPort, want netip.AddrPort) bool {
		for _, e := range set {
			if e == want {
				return true
			}
		}
		return false
	}

	restore := lookupNetIP
	t.Cleanup(func() { lookupNetIP = restore })

	t.Run("empty-lookup-keeps-known-good-and-pinned", func(t *testing.T) {
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }
		m := newMgr()
		m.resolveAndMerge(context.Background())
		if !has(m.endpoints, good) || !has(m.endpoints, pinned) {
			t.Fatalf("empty lookup dropped a working endpoint: %v", m.endpoints)
		}
	})

	t.Run("poisoned-lookup-keeps-pinned-and-does-not-evict", func(t *testing.T) {
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{poison.Addr()}, nil
		}
		m := newMgr()
		m.resolveAndMerge(context.Background())
		if !has(m.endpoints, pinned) {
			t.Fatalf("poisoned lookup dropped the pinned alternate: %v", m.endpoints)
		}
		if !has(m.endpoints, good) {
			t.Fatalf("poisoned lookup dropped the last-known-good address: %v", m.endpoints)
		}
		// The poison address may be ADDED (it is one candidate among several); the race reaches the real relay
		// first. What matters is that the working addresses were not evicted.
	})

	t.Run("hanging-lookup-is-bounded-and-keeps-endpoints", func(t *testing.T) {
		lookupNetIP = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
			<-ctx.Done() // hang until the bounded context expires
			return nil, ctx.Err()
		}
		m := newMgr()
		start := time.Now()
		done := make(chan struct{})
		go func() { m.resolveAndMerge(context.Background()); close(done) }()
		select {
		case <-done:
		case <-time.After(endpointResolveTimeout + 3*time.Second):
			t.Fatalf("resolveAndMerge did not return within the bounded lookup time")
		}
		if elapsed := time.Since(start); elapsed > endpointResolveTimeout+2*time.Second {
			t.Fatalf("lookup was not bounded: took %v", elapsed)
		}
		if !has(m.endpoints, good) || !has(m.endpoints, pinned) {
			t.Fatalf("hanging lookup dropped a working endpoint: %v", m.endpoints)
		}
	})

	t.Run("fresh-lookup-is-merged-not-dropped", func(t *testing.T) {
		fresh := netip.MustParseAddrPort("203.0.113.11:443")
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{fresh.Addr()}, nil
		}
		m := newMgr()
		m.resolveAndMerge(context.Background())
		if !has(m.endpoints, fresh) || !has(m.endpoints, pinned) {
			t.Fatalf("merge lost the fresh address or the pinned alternate: %v", m.endpoints)
		}
	})
}
