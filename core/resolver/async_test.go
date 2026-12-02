package resolver

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// asyncUpstream answers through ExchangeAsync, completing from another goroutine as core/doh does.
type asyncUpstream struct{ *fakeUpstream }

func (a asyncUpstream) ExchangeAsync(query, buf []byte, done func([]byte, error)) {
	q := append([]byte(nil), query...)
	go func() { done(a.Exchange(context.Background(), q, buf)) }()
}

// TestAsyncPaths runs the answer, failure, fallback and strict paths through an asynchronous upstream.
func TestAsyncPaths(t *testing.T) {
	q := clientQuery{id: 31, name: "example.com.", qtype: dnsmessage.TypeA, edns: true}
	r := newTest(t, asyncUpstream{&fakeUpstream{}}, nil)
	a := parseMsg(t, ask(t, r, client, r4, q.build(t), wait))
	if a.Header.ID != 31 || len(a.Answers) != 2 || findOPT(a) == nil || hasOption(findOPT(a), optionPadding) {
		t.Fatalf("async answer %+v", a)
	}
	down := asyncUpstream{&fakeUpstream{answer: func([]byte) ([]byte, error) { return nil, errUpstream }}}
	r = newTest(t, down, nil)
	if a := parseMsg(t, ask(t, r, client, r4, q.build(t), wait)); a.Header.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("async failure %+v", a)
	}
	fallback := &fakeUpstream{}
	r = newTest(t, down, func(c *Config) { c.Fallback = fallback })
	if a := parseMsg(t, ask(t, r, client, r4, q.build(t), wait)); len(a.Answers) != 2 || fallback.calls.Load() != 1 {
		t.Fatalf("async fallback %+v", a)
	}
	strict := newTest(t, down, func(c *Config) { c.Strict = true })
	if got := ask(t, strict, client, r4, q.build(t), 300*time.Millisecond); got != nil {
		t.Fatal("strict async answered a failure")
	}
	// The in-flight limit holds for asynchronous queries too, and every slot comes back.
	block := &fakeUpstream{block: make(chan struct{})}
	r = newTest(t, asyncUpstream{block}, nil)
	for i := range MaxInFlight + 5 {
		r.Intercept(udpPacket(netip.AddrPortFrom(dev4, uint16(30000+i)), netip.AddrPortFrom(r4, 53), q.build(t)))
	}
	if s := r.Stats(); s.Busy != 5 {
		t.Fatalf("busy %d", s.Busy)
	}
	close(block.block)
	deadline := time.Now().Add(wait)
	for len(r.sem) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(r.sem) != 0 {
		t.Fatalf("%d slots never returned", len(r.sem))
	}
}
