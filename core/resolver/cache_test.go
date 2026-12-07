package resolver

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type cacheClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *cacheClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *cacheClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newCached(t *testing.T, up Upstream) (*Resolver, *cacheClock) {
	t.Helper()
	r := newTest(t, up, func(c *Config) { c.DisableCache = false })
	clock := &cacheClock{t: time.Unix(1_000_000, 0)}
	r.cache = newAnswerCache(clock.now)
	return r, clock
}

// The answer cache: a repeat (any case) answers on the device with the client's ID and question and the TTL counted
// down; near expiry a hit refreshes in the background; an expired entry is served stale at once and refreshed; with
// the upstream down a day-old entry still answers; another upstream empties the cache.
func TestAnswerCache(t *testing.T) {
	up := &fakeUpstream{}
	r, clock := newCached(t, up)
	client := netip.MustParseAddrPort("10.0.0.2:5353")
	query := func(id uint16, name string) dnsmessage.Message {
		t.Helper()
		a := ask(t, r, client, r4, clientQuery{id: id, name: name, qtype: dnsmessage.TypeA}.build(t), 2*time.Second)
		if a == nil {
			t.Fatalf("no answer to %s", name)
		}
		return parseMsg(t, a)
	}
	first := query(1, "Example.com.")
	if up.calls.Load() != 1 || len(first.Answers) != 2 {
		t.Fatalf("first: %d calls, %d answers", up.calls.Load(), len(first.Answers))
	}
	clock.add(100 * time.Second)
	hit := query(2, "eXample.COM.")
	if up.calls.Load() != 1 {
		t.Fatalf("a repeat went upstream: %d calls", up.calls.Load())
	}
	if hit.Header.ID != 2 || hit.Questions[0].Name.String() != "eXample.COM." || len(hit.Answers) != 2 ||
		hit.Answers[0].Header.TTL != 200 {
		t.Fatalf("hit: id %d, question %s, %d answers, TTL %d", hit.Header.ID, hit.Questions[0].Name,
			len(hit.Answers), hit.Answers[0].Header.TTL)
	}

	clock.add(180 * time.Second) // 280 of 300 s: the last tenth
	query(3, "example.com.")
	waitCalls(t, up, 2)
	waitRefreshed(t, r)
	if r.Stats().Prefetches != 1 {
		t.Fatalf("prefetches %d", r.Stats().Prefetches)
	}

	clock.add(301 * time.Second) // the refreshed entry expired a second ago
	stale := query(4, "example.com.")
	if stale.Answers[0].Header.TTL != cacheStaleTTL {
		t.Fatalf("stale TTL %d", stale.Answers[0].Header.TTL)
	}
	waitCalls(t, up, 3)
	waitRefreshed(t, r)

	up.answer = func([]byte) ([]byte, error) { return nil, errUpstream }
	clock.add(12 * time.Hour)
	down := query(5, "example.com.")
	if len(down.Answers) != 2 || down.Answers[0].Header.TTL != cacheStaleTTL || r.Stats().StaleServed < 2 {
		t.Fatalf("upstream down: %d answers, TTL %d, stale %d", len(down.Answers), down.Answers[0].Header.TTL,
			r.Stats().StaleServed)
	}

	r.SetUpstream(&fakeUpstream{}, true, nil)
	if n := r.cache.len(); n != 0 {
		t.Fatalf("%d entries after the upstream changed", n)
	}
}

func waitCalls(t *testing.T, up *fakeUpstream, n int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for up.calls.Load() < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := up.calls.Load(); got != n {
		t.Fatalf("%d upstream calls, want %d", got, n)
	}
}

// waitRefreshed waits until no refresh is in flight.
func waitRefreshed(t *testing.T, r *Resolver) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		busy := false
		r.cache.mu.Lock()
		for _, e := range r.cache.m {
			busy = busy || e.pending
		}
		r.cache.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("a refresh is still in flight")
}

// Identical queries while one is upstream wait for its answer: one upstream query, every client answered with its own
// ID.
func TestCoalescedQueries(t *testing.T) {
	up := &fakeUpstream{block: make(chan struct{})}
	r, _ := newCached(t, up)
	for i := range 3 {
		q := clientQuery{id: uint16(10 + i), name: "coalesce.example.", qtype: dnsmessage.TypeAAAA}.build(t)
		from := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), uint16(5000+i))
		if !r.Intercept(udpPacket(from, netip.AddrPortFrom(r4, 53), q)) {
			t.Fatal("not intercepted")
		}
	}
	waitCalls(t, up, 1)
	close(up.block)
	ids := map[uint16]bool{}
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		packet, err := r.Next(ctx)
		cancel()
		if err != nil {
			t.Fatalf("%d answers: %v", len(ids), err)
		}
		var p ipPacket
		if !parseIP(packet, &p) {
			t.Fatal("bad packet")
		}
		ids[parseMsg(t, p.payload).Header.ID] = true
	}
	if len(ids) != 3 || up.calls.Load() != 1 || r.Stats().Coalesced != 2 {
		t.Fatalf("ids %v, %d upstream calls, coalesced %d", ids, up.calls.Load(), r.Stats().Coalesced)
	}
}
