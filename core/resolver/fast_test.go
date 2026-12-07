package resolver

import (
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestSiblingFetch: a missed A question also fetches AAAA, so the AAAA question that follows never reaches the
// upstream on its own.
func TestSiblingFetch(t *testing.T) {
	up := &fakeUpstream{}
	r := newTest(t, up, func(c *Config) { c.DisableCache = false; c.Siblings = true })
	q := clientQuery{id: 1, name: "www.example.com.", qtype: dnsmessage.TypeA}
	if ask(t, r, client, r4, q.build(t), wait) == nil {
		t.Fatal("no answer")
	}
	deadline := time.Now().Add(2 * time.Second)
	for up.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	q6 := clientQuery{id: 3, name: "www.example.com.", qtype: dnsmessage.TypeAAAA}
	a := ask(t, r, client, r4, q6.build(t), wait)
	if a == nil || be16(a) != 3 {
		t.Fatal("no AAAA answer")
	}
	if n := up.calls.Load(); n != 2 {
		t.Fatalf("upstream asked %d times", n)
	}
	if s := r.Stats(); s.Siblings != 1 || s.CacheHits != 1 {
		t.Fatalf("stats %+v", s)
	}
}

// TestRace: a stalled upstream in use loses to a racing one.
func TestRace(t *testing.T) {
	slow := &fakeUpstream{block: make(chan struct{})}
	fast := &fakeUpstream{}
	r := newTest(t, slow, func(c *Config) { c.Race = []Upstream{fast} })
	q := clientQuery{id: 9, name: "race.example.com.", qtype: dnsmessage.TypeTXT}
	if ask(t, r, client, r4, q.build(t), wait) == nil {
		t.Fatal("no answer")
	}
	if r.Stats().RaceWins != 1 {
		t.Fatalf("stats %+v", r.Stats())
	}
}
