package wg

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// TestResolveAndMergeDNSHardening: a reconnect's re-resolution of the primary endpoint must MERGE with the
// last-known-good set, never replace it, so a poisoned, empty or hanging DNS answer cannot drop a working primary
// address; the lookup is time-bounded. (Alternates live in m.alt and are unaffected by this path.)
func TestResolveAndMergeDNSHardening(t *testing.T) {
	good1 := netip.MustParseAddrPort("203.0.113.10:443")
	good2 := netip.MustParseAddrPort("203.0.113.11:443")
	poison := netip.MustParseAddrPort("192.0.2.66:443")

	newMgr := func() *carrierManager {
		return &carrierManager{endpointSpec: "relay.test:443", endpoints: []netip.AddrPort{good1, good2}}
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

	t.Run("empty-lookup-keeps-known-good", func(t *testing.T) {
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }
		m := newMgr()
		m.resolveAndMerge(context.Background())
		if !has(m.endpoints, good1) || !has(m.endpoints, good2) {
			t.Fatalf("empty lookup dropped a known-good address: %v", m.endpoints)
		}
	})

	t.Run("poisoned-lookup-keeps-known-good", func(t *testing.T) {
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{poison.Addr()}, nil
		}
		m := newMgr()
		m.resolveAndMerge(context.Background())
		if !has(m.endpoints, good1) || !has(m.endpoints, good2) {
			t.Fatalf("poisoned lookup dropped a known-good address: %v", m.endpoints)
		}
	})

	t.Run("hanging-lookup-is-bounded-and-keeps-known-good", func(t *testing.T) {
		lookupNetIP = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
			<-ctx.Done()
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
		if !has(m.endpoints, good1) || !has(m.endpoints, good2) {
			t.Fatalf("hanging lookup dropped a known-good address: %v", m.endpoints)
		}
	})

	t.Run("fresh-lookup-is-merged-first", func(t *testing.T) {
		fresh := netip.MustParseAddrPort("203.0.113.12:443")
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{fresh.Addr()}, nil
		}
		m := newMgr()
		m.resolveAndMerge(context.Background())
		if len(m.endpoints) == 0 || m.endpoints[0] != fresh {
			t.Fatalf("fresh address not merged first: %v", m.endpoints)
		}
		if !has(m.endpoints, good1) {
			t.Fatalf("merge dropped a known-good address: %v", m.endpoints)
		}
	})

	t.Run("merge-is-capped", func(t *testing.T) {
		lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.20"), netip.MustParseAddr("203.0.113.21"),
				netip.MustParseAddr("203.0.113.22"),
			}, nil
		}
		m := newMgr()
		m.resolveAndMerge(context.Background())
		if len(m.endpoints) > maxPrimaryEndpoints {
			t.Fatalf("merged set %d exceeds cap %d: %v", len(m.endpoints), maxPrimaryEndpoints, m.endpoints)
		}
	})
}
