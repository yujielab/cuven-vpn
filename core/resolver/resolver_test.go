package resolver

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const wait = 2 * time.Second

// TestQueryUpstreamShape: the upstream sees ID 0, the client's question bytes, one OPT record of ours with the
// client's DO bit and padding to a multiple of 128, and no client subnet or cookie.
func TestQueryUpstreamShape(t *testing.T) {
	up := &fakeUpstream{}
	r := newTest(t, up, nil)
	for _, q := range []clientQuery{
		{id: 0x1234, name: "Example.COM.", qtype: dnsmessage.TypeA},
		{id: 7, name: "www.example.org.", qtype: dnsmessage.TypeAAAA, edns: true, udpSize: 4096, do: true, options: []dnsmessage.Option{
			{Code: optionECS, Data: []byte{0, 1, 24, 0, 192, 0, 2}}, {Code: optionCookie, Data: make([]byte, 8)}}},
	} {
		msg := q.build(t)
		if ask(t, r, client, r4, msg, wait) == nil {
			t.Fatalf("%s: no answer", q.name)
		}
		sent := up.last()
		if len(sent)%queryBlock != 0 {
			t.Errorf("%s: upstream query of %d bytes is not padded to %d", q.name, len(sent), queryBlock)
		}
		m := parseMsg(t, sent)
		if m.Header.ID != 0 || len(m.Questions) != 1 || m.Questions[0].Name.String() != q.name {
			t.Errorf("%s: upstream header %+v question %v", q.name, m.Header, m.Questions)
		}
		opt := findOPT(m)
		if opt == nil || len(m.Additionals) != 1 {
			t.Fatalf("%s: upstream additionals %v", q.name, m.Additionals)
		}
		if opt.Header.DNSSECAllowed() != q.do {
			t.Errorf("%s: DO bit not carried", q.name)
		}
		if hasOption(opt, optionECS) || hasOption(opt, optionCookie) || !hasOption(opt, optionPadding) {
			t.Errorf("%s: upstream options %+v", q.name, opt.Body)
		}
	}
}

// TestAnswerFidelity: the client gets its own ID, the server's records, and its own EDNS state.
func TestAnswerFidelity(t *testing.T) {
	up := &fakeUpstream{}
	r := newTest(t, up, nil)
	// Without EDNS: no OPT record, the records unchanged.
	a := parseMsg(t, ask(t, r, client, r4, clientQuery{id: 0xbeef, name: "example.com.", qtype: dnsmessage.TypeA}.build(t), wait))
	if a.Header.ID != 0xbeef || !a.Header.Response || len(a.Answers) != 2 || findOPT(a) != nil {
		t.Fatalf("plain client: %+v", a)
	}
	// With EDNS: an OPT record without padding, the server's other options kept.
	a = parseMsg(t, ask(t, r, client, r4, clientQuery{id: 9, name: "example.com.", qtype: dnsmessage.TypeA, edns: true}.build(t), wait))
	opt := findOPT(a)
	if opt == nil || hasOption(opt, optionPadding) || !hasOption(opt, 15) {
		t.Fatalf("EDNS client: %+v", a.Additionals)
	}
	// Over IPv6 to r6.
	from6 := netip.AddrPortFrom(dev6, 52000)
	a = parseMsg(t, ask(t, r, from6, r6, clientQuery{id: 3, name: "example.com.", qtype: dnsmessage.TypeAAAA}.build(t), wait))
	if a.Header.ID != 3 || len(a.Answers) != 2 {
		t.Fatalf("IPv6: %+v", a)
	}
	// An extended RCODE the plain client cannot see becomes SERVFAIL.
	up.answer = func(q []byte) ([]byte, error) { return buildAnswer(q, answerSpec{extRCode: true}) }
	a = parseMsg(t, ask(t, r, client, r4, clientQuery{id: 4, name: "example.com.", qtype: dnsmessage.TypeA}.build(t), wait))
	if a.Header.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("extended RCODE to a plain client: %v", a.Header.RCode)
	}
	// An OPT record before A glue is moved last and cleaned (no padding), the glue intact; a client without EDNS
	// gets no OPT record at all.
	up.answer = func(q []byte) ([]byte, error) {
		return buildAnswer(q, answerSpec{records: 1, optFirst: true, pad: true})
	}
	a = parseMsg(t, ask(t, r, client, r4, clientQuery{id: 5, name: "example.com.", qtype: dnsmessage.TypeA, edns: true}.build(t), wait))
	opt = findOPT(a)
	if len(a.Answers) != 1 || len(a.Additionals) != 2 || opt == nil || hasOption(opt, optionPadding) ||
		a.Additionals[1].Header.Type != dnsmessage.TypeOPT || r.Stats().OPTPassed != 0 {
		t.Errorf("OPT not last: %+v, stats %+v", a.Additionals, r.Stats())
	}
	a = parseMsg(t, ask(t, r, client, r4, clientQuery{id: 6, name: "example.com.", qtype: dnsmessage.TypeA}.build(t), wait))
	if len(a.Additionals) != 1 || findOPT(a) != nil {
		t.Errorf("OPT not last, plain client: %+v", a.Additionals)
	}
	// A client speaking an EDNS version we do not gets BADVERS.
	a = parseMsg(t, ask(t, r, client, r4, badVersion(t), wait))
	if opt := findOPT(a); opt == nil || opt.Header.ExtendedRCode(a.Header.RCode) != dnsmessage.RCode(16) {
		t.Errorf("BADVERS: %+v", a)
	}
}

func badVersion(t *testing.T) []byte {
	msg := clientQuery{id: 7, name: "example.com.", qtype: dnsmessage.TypeA, edns: true}.build(t)
	msg[len(msg)-5] = 1 // the OPT record's version byte (second TTL byte); no options follow
	return msg
}

// TestTruncation: TC=1 with the question only when the answer exceeds the client's UDP limit.
func TestTruncation(t *testing.T) {
	up := &fakeUpstream{answer: func(q []byte) ([]byte, error) { return buildAnswer(q, answerSpec{records: 1, txtSize: 1400}) }}
	r := newTest(t, up, nil)
	for _, c := range []struct {
		q         clientQuery
		truncated bool
	}{
		{clientQuery{id: 1, name: "big.example.", qtype: dnsmessage.TypeTXT}, true},
		{clientQuery{id: 2, name: "big.example.", qtype: dnsmessage.TypeTXT, edns: true, udpSize: 1232}, true},
		{clientQuery{id: 3, name: "big.example.", qtype: dnsmessage.TypeTXT, edns: true, udpSize: 4096}, true}, // capped at 1232
		{clientQuery{id: 4, name: "big.example.", qtype: dnsmessage.TypeTXT, edns: true, udpSize: 100}, true},  // below 512 means 512
	} {
		raw := ask(t, r, client, r4, c.q.build(t), wait)
		a := parseMsg(t, raw)
		if a.Header.Truncated != c.truncated {
			t.Errorf("id %d: truncated %v, want %v (%d bytes)", c.q.id, a.Header.Truncated, c.truncated, len(raw))
		}
		if c.truncated && (len(a.Answers) != 0 || len(a.Questions) != 1 || (findOPT(a) != nil) != c.q.edns) {
			t.Errorf("id %d: truncated answer %+v", c.q.id, a)
		}
		if !c.truncated && len(a.Answers) != 1 {
			t.Errorf("id %d: full answer has %d records", c.q.id, len(a.Answers))
		}
	}
}

type testFilter struct {
	block map[string]bool
	mu    sync.Mutex
	seen  [][]byte // the name slices the filter was handed, to check they are zeroed after
	cloak func(answer []byte) bool
}

func (f *testFilter) AnswerVerdict(msg []byte) (bool, uint16) {
	return f.cloak != nil && f.cloak(msg), 18
}

func (f *testFilter) Verdict(name []byte) (bool, uint16) {
	f.mu.Lock()
	f.seen = append(f.seen, name)
	f.mu.Unlock()
	if f.block[string(name)] {
		return true, 17
	}
	return false, 0
}

// TestBlockedAnswer: a blocked name gets NOERROR with no records and the synthetic SOA for every type, and never
// reaches the upstream; the name the filter saw is zeroed after the verdict (I8).
func TestBlockedAnswer(t *testing.T) {
	up := &fakeUpstream{}
	f := &testFilter{block: map[string]bool{"tracker.example": true}}
	r := newTest(t, up, func(c *Config) { c.Filter = f })
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS, dnsmessage.TypeTXT} {
		a := parseMsg(t, ask(t, r, client, r4, clientQuery{id: 11, name: "Tracker.Example.", qtype: qt, edns: true}.build(t), wait))
		if a.Header.RCode != dnsmessage.RCodeSuccess || len(a.Answers) != 0 || len(a.Authorities) != 1 ||
			a.Authorities[0].Header.Type != dnsmessage.TypeSOA || findOPT(a) == nil || a.Header.ID != 11 {
			t.Fatalf("%v: blocked answer %+v", qt, a)
		}
	}
	if up.calls.Load() != 0 {
		t.Fatal("a blocked name reached the upstream")
	}
	if ask(t, r, client, r4, clientQuery{id: 12, name: "fine.example.", qtype: dnsmessage.TypeA}.build(t), wait) == nil || up.calls.Load() != 1 {
		t.Fatal("an unlisted name was not resolved upstream")
	}
	r.Close() // every job is back in the pool
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, name := range f.seen {
		if slices.ContainsFunc(name[:cap(name)], func(b byte) bool { return b != 0 }) {
			t.Fatalf("the name slot was not zeroed after the verdict: %q", name)
		}
	}
	if s := r.Stats(); s.Blocked != 4 {
		t.Errorf("blocked count %d", s.Blocked)
	}
}

func TestLocalNames(t *testing.T) {
	up := &fakeUpstream{}
	r := newTest(t, up, nil)
	cases := []struct {
		name  string
		qtype dnsmessage.Type
		rcode dnsmessage.RCode
		addrs int
	}{
		{"localhost.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1},
		{"app.localhost.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, 1},
		{"localhost.", dnsmessage.TypeMX, dnsmessage.RCodeSuccess, 0},
		{"foo.invalid.", dnsmessage.TypeA, dnsmessage.RCodeNameError, 0},
		{"printer.home.arpa.", dnsmessage.TypeA, dnsmessage.RCodeNameError, 0},
		{"1.0.168.192.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.RCodeNameError, 0},
		{"4.3.19.198.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.RCodeNameError, 0},
		{"9.9.20.172.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.RCodeNameError, 0},
		{"_dns.resolver.arpa.", dnsmessage.TypeSVCB, dnsmessage.RCodeSuccess, 0},
	}
	for _, c := range cases {
		a := parseMsg(t, ask(t, r, client, r4, clientQuery{id: 1, name: c.name, qtype: c.qtype}.build(t), wait))
		if a.Header.RCode != c.rcode || len(a.Answers) != c.addrs {
			t.Errorf("%s %v: rcode %v, %d answers", c.name, c.qtype, a.Header.RCode, len(a.Answers))
		}
	}
	if up.calls.Load() != 0 {
		t.Fatalf("%d local names reached the upstream", up.calls.Load())
	}
	// Public reverse zones and 172.32/16 are not local.
	ask(t, r, client, r4, clientQuery{id: 1, name: "1.0.32.172.in-addr.arpa.", qtype: dnsmessage.TypePTR}.build(t), wait)
	if up.calls.Load() != 1 {
		t.Fatal("a public reverse name was answered locally")
	}
	// With a plain upstream resolver.arpa goes upstream (DESIGN13 C-c).
	plain := newTest(t, up, func(c *Config) { c.Encrypted = false })
	ask(t, plain, client, r4, clientQuery{id: 1, name: "_dns.resolver.arpa.", qtype: dnsmessage.TypeSVCB}.build(t), wait)
	if up.calls.Load() != 2 {
		t.Fatal("resolver.arpa answered locally with a plain upstream")
	}
}

// TestUpstreamFailure: SERVFAIL in 标准, the plain fallback when configured, and silence in strict modes.
func TestUpstreamFailure(t *testing.T) {
	down := &fakeUpstream{answer: func([]byte) ([]byte, error) { return nil, errUpstream }}
	q := clientQuery{id: 21, name: "example.com.", qtype: dnsmessage.TypeA, edns: true}

	r := newTest(t, down, nil)
	a := parseMsg(t, ask(t, r, client, r4, q.build(t), wait))
	if a.Header.RCode != dnsmessage.RCodeServerFailure || a.Header.ID != 21 || findOPT(a) == nil {
		t.Errorf("standard: %+v", a)
	}

	fallback := &fakeUpstream{}
	r = newTest(t, down, func(c *Config) { c.Fallback = fallback })
	a = parseMsg(t, ask(t, r, client, r4, q.build(t), wait))
	if len(a.Answers) != 2 || fallback.calls.Load() != 1 || r.Stats().Fallback != 1 {
		t.Errorf("fallback: %+v", a)
	}

	strict := newTest(t, down, func(c *Config) { c.Strict = true })
	if got := ask(t, strict, client, r4, q.build(t), 300*time.Millisecond); got != nil {
		t.Errorf("strict mode answered a failed query: %x", got)
	}
	if s := strict.Stats(); s.Failed != 1 {
		t.Errorf("strict failure not counted: %+v", s)
	}

	// An answer to another question is never passed on.
	wrong := &fakeUpstream{answer: func(q []byte) ([]byte, error) {
		return clientQuery{id: 0, name: "other.example.", qtype: dnsmessage.TypeA}.build(t), nil
	}}
	r = newTest(t, wrong, nil)
	a = parseMsg(t, ask(t, r, client, r4, q.build(t), wait))
	if a.Header.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("mismatched answer: %+v", a)
	}
}

// TestInterceptTakesEverything: every packet to a served address is taken; only DNS gets an answer (I7).
func TestInterceptTakesEverything(t *testing.T) {
	up := &fakeUpstream{}
	r := newTest(t, up, nil)
	msg := clientQuery{id: 1, name: "example.com.", qtype: dnsmessage.TypeA}.build(t)
	for name, packet := range map[string][]byte{
		"UDP to port 853": udpPacket(client, netip.AddrPortFrom(r4, 853), msg),
		"UDP to port 443": udpPacket(client, netip.AddrPortFrom(r4, 443), msg),
		"mapped r4":       udpPacket(netip.AddrPortFrom(dev6, 1), netip.AddrPortFrom(netip.AddrFrom16(r4.As16()), 443), msg),
		"ICMP":            icmpTo(r4),
		"truncated IPv4":  udpPacket(client, netip.AddrPortFrom(r4, 53), msg)[:24],
		"not DNS":         udpPacket(client, netip.AddrPortFrom(r4, 53), []byte("hello")),
		"a response":      udpPacket(client, netip.AddrPortFrom(r4, 53), parseAndFlip(msg)),
		"fragment":        fragment(udpPacket(client, netip.AddrPortFrom(r4, 53), msg)),
	} {
		if !r.Intercept(packet) {
			t.Errorf("%s: not taken", name)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if p := r.TryNext(); p != nil {
		t.Errorf("something was answered: %x", p)
	}
	if up.calls.Load() != 0 {
		t.Error("the upstream was asked")
	}
	other := netip.MustParseAddr("192.0.2.53")
	if r.Intercept(udpPacket(client, netip.AddrPortFrom(other, 53), msg)) {
		t.Error("a query to another server was taken")
	}
}

func icmpTo(dst netip.Addr) []byte {
	p := appendIPHeader(nil, dev4, dst, 1, 8)
	return append(p, 8, 0, 0, 0, 0, 0, 0, 0)
}

func parseAndFlip(msg []byte) []byte {
	m := append([]byte(nil), msg...)
	m[2] |= 0x80
	return m
}

func fragment(p []byte) []byte {
	q := append([]byte(nil), p...)
	q[6] |= 0x20 // more fragments
	return q
}

type panicFilter struct{}

func (panicFilter) Verdict([]byte) (bool, uint16)       { panic("filter bug") }
func (panicFilter) AnswerVerdict([]byte) (bool, uint16) { panic("filter bug") }

// TestFaultFailsClosed: a panic moves the resolver to the fault state, reported, and from then on every packet to a
// served address is still taken and dropped.
func TestFaultFailsClosed(t *testing.T) {
	up := &fakeUpstream{}
	r := newTest(t, up, func(c *Config) { c.Filter = panicFilter{} })
	msg := clientQuery{id: 1, name: "example.com.", qtype: dnsmessage.TypeA}.build(t)
	if !r.Intercept(udpPacket(client, netip.AddrPortFrom(r4, 53), msg)) {
		t.Fatal("not taken")
	}
	if !r.Faulted() || r.Stats().Faults != 1 {
		t.Fatalf("no fault: %+v", r.Stats())
	}
	r.SetFilter(nil)
	for range 5 {
		if !r.Intercept(udpPacket(client, netip.AddrPortFrom(r4, 53), msg)) {
			t.Fatal("not taken after the fault")
		}
	}
	time.Sleep(50 * time.Millisecond)
	if r.TryNext() != nil || up.calls.Load() != 0 {
		t.Fatal("a faulted resolver answered or asked upstream")
	}
}

// TestBusy: at most MaxInFlight queries wait for the upstream; more are dropped and counted.
func TestBusy(t *testing.T) {
	up := &fakeUpstream{block: make(chan struct{})}
	r := newTest(t, up, nil)
	msg := clientQuery{id: 1, name: "example.com.", qtype: dnsmessage.TypeA}.build(t)
	for i := range MaxInFlight + 10 {
		r.Intercept(udpPacket(netip.AddrPortFrom(dev4, uint16(30000+i)), netip.AddrPortFrom(r4, 53), msg))
	}
	if s := r.Stats(); s.Busy != 10 {
		t.Fatalf("busy %d, want 10", s.Busy)
	}
	close(up.block)
	got := 0
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for got < MaxInFlight {
		if _, err := r.Next(ctx); err != nil {
			break
		}
		got++
	}
	if got != MaxInFlight {
		t.Fatalf("%d answers, want %d", got, MaxInFlight)
	}
}

// TestCloseWithQueriesInFlight: Close returns with queries in flight, and nothing is answered after.
func TestCloseWithQueriesInFlight(t *testing.T) {
	up := &fakeUpstream{block: make(chan struct{})}
	r := newTest(t, up, nil)
	msg := clientQuery{id: 1, name: "example.com.", qtype: dnsmessage.TypeA}.build(t)
	var wg sync.WaitGroup
	var stop atomic.Bool
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; !stop.Load(); j++ {
				r.Intercept(udpPacket(netip.AddrPortFrom(dev4, uint16(20000+i*1000+j%1000)), netip.AddrPortFrom(r4, 53), msg))
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	done := make(chan struct{})
	go func() { r.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close hung")
	}
	stop.Store(true)
	wg.Wait()
	if r.TryNext() != nil {
		t.Fatal("an answer after Close")
	}
}

func TestNewRefuses(t *testing.T) {
	up := &fakeUpstream{}
	for name, cfg := range map[string]Config{
		"no upstream": {Addresses: []netip.Addr{r4}},
		"no address":  {Upstream: up},
		"invalid":     {Upstream: up, Addresses: []netip.Addr{{}}},
		"unspecified": {Upstream: up, Addresses: []netip.Addr{netip.IPv4Unspecified()}},
		"five":        {Upstream: up, Addresses: []netip.Addr{r4, r4, r4, r4, r4}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServesDoesNotAllocate(t *testing.T) {
	r := newTest(t, &fakeUpstream{}, nil)
	packet := udpPacket(client, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 443), make([]byte, 100))
	if n := testing.AllocsPerRun(1000, func() { _ = r.Intercept(packet) }); n != 0 {
		t.Fatalf("Intercept of a foreign packet allocates %v times", n)
	}
}

func BenchmarkInterceptForeign(b *testing.B) {
	r := newTest(b, &fakeUpstream{}, nil)
	packet := udpPacket(client, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 443), make([]byte, 1200))
	b.ReportAllocs()
	for b.Loop() {
		_ = r.Intercept(packet)
	}
}

// BenchmarkQuery measures the resolver's own work per query (intake, preparation, restoration, the answer packet),
// with an upstream that answers immediately.
func BenchmarkQuery(b *testing.B) {
	r := newTest(b, &fakeUpstream{}, nil)
	packet := udpPacket(client, netip.AddrPortFrom(r4, 53), clientQuery{id: 1, name: "www.example.com.", qtype: dnsmessage.TypeA, edns: true}.build(b))
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		r.Intercept(packet)
		p, _ := r.Next(ctx)
		clear(p)
	}
}

// TestAnswerVerdict: an upstream answer the filter's alias walk blocks (CNAME cloaking) reaches the client as the
// blocked answer.
func TestAnswerVerdict(t *testing.T) {
	f := &testFilter{cloak: func([]byte) bool { return true }}
	r := newTest(t, &fakeUpstream{}, func(c *Config) { c.Filter = f })
	a := parseMsg(t, ask(t, r, client, r4, clientQuery{id: 41, name: "metrics.shop.example.", qtype: dnsmessage.TypeA}.build(t), wait))
	if len(a.Answers) != 0 || len(a.Authorities) != 1 || a.Header.ID != 41 || r.Stats().Blocked != 1 {
		t.Fatalf("cloaked answer %+v", a)
	}
}
