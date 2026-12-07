package resolver

import (
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestFastCacheAndSibling: with 快速解析 a repeated question is answered from the cache with the client's own ID,
// and a missed A question also fetches AAAA, so the AAAA question that follows never reaches the upstream.
func TestFastCacheAndSibling(t *testing.T) {
	up := &fakeUpstream{}
	r := newTest(t, up, func(c *Config) { c.Fast = true })
	q := clientQuery{id: 1, name: "www.example.com.", qtype: dnsmessage.TypeA}
	if ask(t, r, client, r4, q.build(t), wait) == nil {
		t.Fatal("no answer")
	}
	deadline := time.Now().Add(2 * time.Second)
	for up.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	calls := up.calls.Load()
	q.id, q.name = 2, "WWW.example.com."
	a := ask(t, r, client, r4, q.build(t), wait)
	if a == nil || be16(a) != 2 || len(parseMsg(t, a).Answers) != 2 {
		t.Fatalf("cached answer %x", a)
	}
	q6 := clientQuery{id: 3, name: "www.example.com.", qtype: dnsmessage.TypeAAAA}
	if ask(t, r, client, r4, q6.build(t), wait) == nil {
		t.Fatal("no AAAA answer")
	}
	if up.calls.Load() != calls || calls != 2 {
		t.Fatalf("upstream asked %d times (after warm-up %d)", up.calls.Load(), calls)
	}
	if s := r.Stats(); s.CacheHits != 2 || s.Siblings != 1 {
		t.Fatalf("stats %+v", s)
	}
}

// TestFastRace: a stalled primary loses to a racing upstream.
func TestFastRace(t *testing.T) {
	slow := &fakeUpstream{block: make(chan struct{})}
	fast := &fakeUpstream{}
	r := newTest(t, slow, func(c *Config) { c.Fast = true; c.Race = []Upstream{fast} })
	q := clientQuery{id: 9, name: "race.example.com.", qtype: dnsmessage.TypeTXT}
	if ask(t, r, client, r4, q.build(t), wait) == nil {
		t.Fatal("no answer")
	}
	if r.Stats().RaceWins != 1 {
		t.Fatalf("stats %+v", r.Stats())
	}
}
