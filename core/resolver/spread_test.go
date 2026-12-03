package resolver

import (
	"math/rand/v2"
	"strconv"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestRegistrable(t *testing.T) {
	for name, want := range map[string]string{
		"www.example.com":   "example.com",
		"a.b.example.com":   "example.com",
		"example.com":       "example.com",
		"com":               "com",
		"www.bbc.co.uk":     "bbc.co.uk",
		"bbc.co.uk":         "bbc.co.uk",
		"www.taobao.com.cn": "taobao.com.cn",
		"news.example.de":   "example.de",
		"user.github.io":    "github.io",
		"img.alicdn.com":    "alicdn.com",
		"x.gov.au":          "x.gov.au",
	} {
		if got := string(registrable([]byte(name))); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// TestSpreadOracle is DESIGN13 §3.13's oracle on a synthetic replay: over many sessions each provider's accumulated
// share of the registrable domains stays ≤ 1/k + 0.05, and every name of a site goes to the same provider.
func TestSpreadOracle(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 9))
	for _, k := range []int{2, 3} {
		seen := make([]map[string]bool, k)
		for i := range seen {
			seen[i] = map[string]bool{}
		}
		sites := 5000
		for range 200 { // sessions
			for range 50 { // names per session
				site := "site" + strconv.Itoa(rng.IntN(sites)) + []string{".com", ".co.uk", ".cn", ".com.cn"}[rng.IntN(4)]
				name := []string{"www.", "api.", "img.", ""}[rng.IntN(4)] + site
				seen[shardOf([]byte(name), k)][site] = true
			}
		}
		total := 0
		for _, s := range seen {
			total += len(s)
		}
		for i, s := range seen {
			if share := float64(len(s)) / float64(total); share > 1/float64(k)+0.05 {
				t.Errorf("k=%d provider %d sees %.3f of the sites", k, i, share)
			}
		}
		if shardOf([]byte("www.example.com"), k) != shardOf([]byte("cdn.api.example.com"), k) {
			t.Error("one site split across providers")
		}
	}
}

// TestSpreadRoutes: queries reach the provider of their site, and a blocked name reaches none.
func TestSpreadRoutes(t *testing.T) {
	ups := []*fakeUpstream{{}, {}, {}}
	spread := []Upstream{ups[0], ups[1], ups[2]}
	r := newTest(t, ups[0], func(c *Config) { c.Spread = spread })
	for i, name := range []string{"www.example.com.", "api.example.com.", "example.com."} {
		ask(t, r, client, r4, clientQuery{id: uint16(i), name: name, qtype: dnsmessage.TypeA}.build(t), wait)
	}
	want := shardOf([]byte("example.com"), 3)
	for i, up := range ups {
		if got := up.calls.Load(); (i == want) != (got == 3) || (i != want && got != 0) {
			t.Errorf("provider %d: %d queries (site's provider %d)", i, got, want)
		}
	}
}

// TestSpreadFallbackOnlyPrimary (the lead's review): with every provider failing, only the primary's own sites fall
// back to the plain server (the primary's); another provider's site gets SERVFAIL, never a plain query.
func TestSpreadFallbackOnlyPrimary(t *testing.T) {
	down := func() *fakeUpstream {
		return &fakeUpstream{answer: func([]byte) ([]byte, error) { return nil, errUpstream }}
	}
	spread := []Upstream{down(), down(), down()}
	fallback := &fakeUpstream{}
	r := newTest(t, spread[0], func(c *Config) { c.Spread = spread; c.Fallback = fallback })
	primary := 0
	for i := range 30 {
		site := "site" + strconv.Itoa(i) + ".example"
		if shardOf([]byte(site), 3) == 0 {
			primary++
		}
		a := parseMsg(t, ask(t, r, client, r4, clientQuery{id: uint16(i), name: site + ".", qtype: dnsmessage.TypeA}.build(t), wait))
		want := dnsmessage.RCodeServerFailure
		if shardOf([]byte(site), 3) == 0 {
			want = dnsmessage.RCodeSuccess
		}
		if a.Header.RCode != want {
			t.Fatalf("%s (shard %d): %v", site, shardOf([]byte(site), 3), a.Header.RCode)
		}
	}
	if primary == 0 || primary == 30 {
		t.Fatal("the sample does not cover both cases")
	}
	if got := fallback.calls.Load(); got != int64(primary) {
		t.Fatalf("%d plain fallbacks, want %d (the primary's sites only)", got, primary)
	}
}
