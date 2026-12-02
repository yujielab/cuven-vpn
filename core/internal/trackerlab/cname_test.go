//go:build trackerlab

package trackerlab

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers CNAME queries from cnames and HTTPS queries from aliases (AliasMode), NOERROR/NODATA otherwise.
func fakeDNS(t *testing.T, cnames, aliases map[string]string) Exchanger {
	return func(_ context.Context, q []byte) ([]byte, error) {
		var m dnsmessage.Message
		if err := m.Unpack(q); err != nil {
			t.Fatal(err)
		}
		question := m.Questions[0]
		name := strings.TrimSuffix(question.Name.String(), ".")
		resp := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions}
		rh := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
		switch question.Type {
		case dnsmessage.TypeCNAME:
			if target, ok := cnames[name]; ok {
				rh.Type = dnsmessage.TypeCNAME
				resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target + ".")}})
			}
		case dnsmessage.TypeHTTPS:
			if target, ok := aliases[name]; ok {
				rh.Type = dnsmessage.TypeHTTPS
				resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 0, Target: dnsmessage.MustNewName(target + ".")}}})
			}
		}
		return resp.Pack()
	}
}

func TestCrawl(t *testing.T) {
	c := &Catalog{V: 1, Services: []Service{{ID: 7, Name: "Vendor", Cat: CatAnalytics, Suffixes: []string{"collect.vendor.example"}}}}
	ask := fakeDNS(t, map[string]string{
		"metrics.site.example":   "site.c.collect.vendor.example",
		"two.site.example":       "middle.cdn.example",
		"middle.cdn.example":     "x.collect.vendor.example",
		"loop.site.example":      "loop2.site.example",
		"loop2.site.example":     "loop.site.example",
		"www.site.example":       "site.cdn.example",
		"collect.vendor.example": "edge.vendor.example",
		"eu.vendor.example":      "collect.vendor.example",
	}, map[string]string{"alias.site.example": "collect.vendor.example"})
	var slept time.Duration
	found, failed := Crawl(context.Background(), c, ask,
		[]string{"metrics.site.example", "two.site.example", "loop.site.example", "www.site.example", "alias.site.example", "collect.vendor.example", "eu.vendor.example", "bad name"},
		time.Second, func(d time.Duration) { slept += d })
	got := map[string]uint16{}
	for _, f := range found {
		got[f.Name] = f.Service
	}
	if len(got) != 3 || got["metrics.site.example"] != 7 || got["two.site.example"] != 7 || got["alias.site.example"] != 7 {
		t.Fatalf("found %+v", found)
	}
	if !strings.Contains(failed["loop.site.example"], "loop") || failed["bad name"] == "" || len(failed) != 2 {
		t.Fatalf("failed %v", failed)
	}
	// One interval between any two queries, not between names.
	if slept < 10*time.Second {
		t.Fatalf("slept %v: the limit is per query", slept)
	}
	// Exactly eight links are fine; a ninth is refused.
	eight := map[string]string{}
	for i := 0; i < 8; i++ {
		eight[strings.Repeat("a", i+1)+".chain.example"] = strings.Repeat("a", i+2) + ".chain.example"
	}
	if chain, err := Chain(context.Background(), fakeDNS(t, eight, nil), "a.chain.example"); err != nil || len(chain) != 8 {
		t.Fatalf("eight links: %v %v", chain, err)
	}
	// A truncated answer is a failure, not "no alias"; so is an answer to another question.
	truncated := func(ctx context.Context, q []byte) ([]byte, error) {
		r, err := ask(ctx, q)
		r[2] |= 0x02
		return r, err
	}
	if _, err := Chain(context.Background(), truncated, "metrics.site.example"); err == nil {
		t.Fatal("a truncated answer was read as an answer")
	}
	other := func(ctx context.Context, q []byte) ([]byte, error) {
		var m dnsmessage.Message
		m.Unpack(q)
		m.Questions[0].Name = dnsmessage.MustNewName("other.site.example.")
		q2, _ := m.Pack()
		return ask(ctx, q2)
	}
	if _, err := Chain(context.Background(), other, "metrics.site.example"); err == nil {
		t.Fatal("an answer to another question was accepted")
	}
	// The floor holds whatever interval the caller passes.
	var floor time.Duration
	Crawl(context.Background(), c, ask, []string{"metrics.site.example"}, 0, func(d time.Duration) { floor += d })
	if floor < 2*MinQueryInterval {
		t.Fatalf("interval 0 slept %v", floor)
	}
	// A chain longer than eight links is refused.
	long := map[string]string{}
	for i := 0; i < 10; i++ {
		long[strings.Repeat("a", i+1)+".chain.example"] = strings.Repeat("a", i+2) + ".chain.example"
	}
	if _, err := Chain(context.Background(), fakeDNS(t, long, nil), "a.chain.example"); err == nil {
		t.Fatal("an over-long chain was followed")
	}
	// A response with another id is refused.
	wrongID := func(ctx context.Context, q []byte) ([]byte, error) {
		r, err := ask(ctx, q)
		r[0] ^= 0xff
		return r, err
	}
	if _, err := Chain(context.Background(), wrongID, "metrics.site.example"); err == nil {
		t.Fatal("a mismatched response was accepted")
	}
	broken := func(context.Context, []byte) ([]byte, error) { return nil, errors.New("timeout") }
	if _, err := Chain(context.Background(), broken, "metrics.site.example"); err == nil {
		t.Fatal("a transport error was swallowed")
	}
}

func FuzzChain(f *testing.F) {
	f.Add([]byte{0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, resp []byte) {
		ask := func(_ context.Context, q []byte) ([]byte, error) {
			r := append([]byte(nil), resp...)
			if len(r) >= 2 && len(q) >= 2 {
				copy(r, q[:2]) // let the id match so parsing goes past the header
			}
			return r, nil
		}
		Chain(context.Background(), ask, "a.site.example")
	})
}
