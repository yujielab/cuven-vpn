package shield

import (
	"bytes"
	"encoding/json"
	"runtime"
	"slices"
	"testing"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// segments returns the TCP segments of payload cut at cuts, with the stream starting at isn+1.
func segments(port uint16, isn uint32, payload []byte, cuts ...int) [][]byte {
	cuts = append(append([]int{0}, cuts...), len(payload))
	var out [][]byte
	for i := 0; i+1 < len(cuts); i++ {
		out = append(out, tcpPacket(device4, server4, port, 443, isn+1+uint32(cuts[i]), 1, tcpACK, payload[cuts[i]:cuts[i+1]]))
	}
	return out
}

// Review finding 1: the first segment of a hello arriving after a later one. With the SYN seen, the later segment is
// held by its offset and the first one, which completes the hello, is the one rewritten.
func TestTLSFirstSegmentLast(t *testing.T) {
	hello := realHello(t, "inapps.appsflyer.com", true)
	for _, order := range [][]int{{1, 0}, {1, 0, 2}, {2, 1, 0}} {
		s, _ := testShield(t, Config{})
		const isn = 7000
		s.Outbound(tcpPacket(device4, server4, 54000, 443, isn, 0, tcpSYN, nil))
		cuts := []int{600}
		if len(order) == 3 {
			cuts = []int{500, 1000}
		}
		segs := segments(54000, isn, hello, cuts...)
		for k, i := range order {
			s.Outbound(segs[i])
			rst := segs[i][20+13]&tcpRST != 0
			if last := k == len(order)-1; rst != last {
				t.Fatalf("order %v: segment %d reset=%v", order, i, rst)
			}
		}
		if g := s.Stats().Gates["tls"]; g.Blocked != 1 || s.tcp.active.Load() != 0 || s.tcp.freshN.Load() != 0 {
			t.Fatalf("order %v: %+v, stashes %d, fresh %d", order, g, s.tcp.active.Load(), s.tcp.freshN.Load())
		}
	}
}

// A stream that is not TLS or HTTP, started out of order, is released without a count.
func TestFreshNonTLSReleased(t *testing.T) {
	s, _ := testShield(t, Config{})
	s.Outbound(tcpPacket(device4, server4, 54001, 443, 100, 0, tcpSYN, nil))
	data := make([]byte, 900)
	segs := segments(54001, 100, data, 400)
	s.Outbound(segs[1])
	s.Outbound(segs[0])
	if s.tcp.active.Load() != 0 || s.Stats().Gates["tls"].Unchecked != 0 {
		t.Fatal("a non-TLS stream was kept or counted")
	}
}

// Review finding 4: retransmissions do not use up the four-segment bound.
func TestTLSRetransmissionsDoNotCount(t *testing.T) {
	hello := realHello(t, "inapps.appsflyer.com", true)
	s, _ := testShield(t, Config{})
	segs := segments(54002, 9000, hello, 400, 800, 1200)
	for _, i := range []int{0, 1, 1, 1, 2} {
		s.Outbound(segs[i])
	}
	last := segs[3]
	s.Outbound(last)
	if last[20+13]&tcpRST == 0 {
		t.Fatalf("hello with retransmissions not judged: %+v", s.Stats().Gates["tls"])
	}
}

// Review finding 5: bare-LF heads and a Host in a later segment.
func TestHTTPBareLFAndLaterHost(t *testing.T) {
	s, _ := testShield(t, Config{})
	bare := tcpPacket(device4, server4, 54003, 80, 1, 1, tcpACK, []byte("GET / HTTP/1.1\nHost: hm.baidu.com\n\n"))
	s.Outbound(bare)
	if bare[20+13]&tcpRST == 0 {
		t.Fatal("bare-LF head passed")
	}
	first := tcpPacket(device4, server4, 54004, 80, 1, 1, tcpACK, []byte("GET /collect HTTP/1.1\r\nUser-Agent: x\r\n"))
	second := tcpPacket(device4, server4, 54004, 80, 1+38, 1, tcpACK, []byte("Host: hm.baidu.com\r\n\r\n"))
	s.Outbound(first)
	s.Outbound(second)
	if first[20+13]&tcpRST != 0 || second[20+13]&tcpRST == 0 {
		t.Fatal("Host in the second segment not judged on it")
	}
	if g := s.Stats().Gates["http"]; g.Blocked != 2 || g.Unchecked != 0 || s.tcp.active.Load() != 0 {
		t.Fatalf("%+v", g)
	}
}

// Review finding 2: a panicking featurizer disables the sketch, never the shield.
func TestFeaturizerPanicIsolated(t *testing.T) {
	s, _ := testShield(t, Config{})
	s.SetFlowObserver(&recordingObserver{})
	s.SetFeaturizer(func([]byte, *[MaxNameFeatures]uint16) uint8 { panic("featurizer") })
	seg := tcpPacket(device4, server4, 54005, 443, 1, 1, tcpACK, realHello(t, "api.mixpanel.com", false))
	s.Outbound(seg)
	if s.fault.Load() || seg[20+13]&tcpRST == 0 || s.sketch.on.Load() {
		t.Fatal("featurizer panic faulted the shield or left the sketch on")
	}
}

// Review finding 3: a second QUIC connection on the same socket pair within 10 s is judged on its own.
func TestQUICSecondConnectionSameSocket(t *testing.T) {
	s, _ := testShield(t, Config{})
	for _, d := range quicFirstFlight(t, "www.example.org", quic.Version1, false) {
		s.Outbound(udpPacket(device6, server6, 61000, 443, d))
	}
	var last Verdict
	for _, d := range quicFirstFlight(t, "googleads.g.doubleclick.net", quic.Version1, false) {
		if last = s.Outbound(udpPacket(device6, server6, 61000, 443, d)); last == Drop {
			break
		}
	}
	if last != Drop || s.Stats().Gates["quic"].Checked != 2 {
		t.Fatalf("second connection not judged: %+v", s.Stats().Gates["quic"])
	}
}

// Review finding 6: once every blocked flow has aged, the fast path no longer checks the ring.
func TestBlockedRingStopsWhenAged(t *testing.T) {
	s, now := testShield(t, Config{})
	s.Outbound(tcpPacket(device4, server4, 54006, 443, 1, 1, tcpACK, realHello(t, "api.mixpanel.com", false)))
	if !s.blocked.recent(*now) {
		t.Fatal("no recent block")
	}
	*now += blockedMillis
	if s.blocked.recent(*now) {
		t.Fatal("ring still checked after every entry aged")
	}
}

// A truncated answer passes (DESIGN13 C5).
func TestCNAMETruncatedPasses(t *testing.T) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true, Truncated: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("m.shop.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("m.shop.example."), Class: dnsmessage.ClassINET},
		dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("x.omtrdc.net.")})
	msg, _ := b.Finish()
	s, _ := testShield(t, Config{CNAME: true})
	if s.Inbound(udpPacket([]byte{8, 8, 8, 8}, device4, 53, 1000, msg)) != Forward {
		t.Fatal("truncated answer dropped")
	}
}

// The per-packet cost while new flows wait for their first payload (fresh entries exist): DESIGN13 §7.1's budget is
// 100 ns per packet on the fast path.
func BenchmarkOutboundWithFreshFlows(b *testing.B) {
	s, _ := testShield(b, Config{})
	for i := range 32 {
		s.Outbound(tcpPacket(device4, server4, uint16(40000+i), 443, 1, 0, tcpSYN, nil))
	}
	data := tcpPacket(device4, server4, 50040, 443, 1, 1, tcpACK, make([]byte, 1200))
	b.ReportAllocs()
	for b.Loop() {
		s.Outbound(data)
	}
}

// Lead CHANGES on cb3fe0a: two connections interleaved on one 5-tuple are each identified, the listed one blocked.
func TestQUICInterleavedConnectionsSameSocket(t *testing.T) {
	passed := quicFirstFlight(t, "www.example.org", quic.Version1, true)
	listed := quicFirstFlight(t, "googleads.g.doubleclick.net", quic.Version1, true)
	if len(passed) < 2 || len(listed) < 2 {
		t.Skip("one-datagram hellos")
	}
	s, _ := testShield(t, Config{})
	send := func(d []byte) Verdict { return s.Outbound(udpPacket(device6, server6, 61000, 443, d)) }
	if send(listed[0]) != Forward || send(passed[0]) != Forward || send(passed[1]) != Forward {
		t.Fatal("an incomplete or unlisted hello was dropped")
	}
	if send(listed[1]) != Drop {
		t.Fatal("the listed connection's completing datagram passed")
	}
	if g := s.Stats().Gates["quic"]; g.Checked != 2 || g.Blocked != 1 || g.Unchecked != 0 {
		t.Fatalf("%+v", g)
	}
}

// C7/C9 review: a pause and this connection's 放行 undo the experimental blocks; strict honours only the 放行.
func TestExperimentalBlocksUndo(t *testing.T) {
	s, _ := testShield(t, Config{})
	s.SetNameScorer(scoreNames, 1<<16, 8<<16, true)
	beaconFlow(t, s, 56000, "beacon.collector.example", 200)
	s.Apply(Control{Rev: 1, Pause: 600})
	if hello := beaconFlow(t, s, 56001, "beacon.collector.example", 200); hello[20+13]&tcpRST != 0 {
		t.Fatal("suspect block applied during a pause")
	}
	s.Apply(Control{Rev: 2, AllowExperimental: true})
	if hello := beaconFlow(t, s, 56002, "beacon.collector.example", 200); hello[20+13]&tcpRST != 0 {
		t.Fatal("suspect block applied after 放行")
	}
	brands, _ := ParseBrands([]byte("zvorkel zvorkel.example\n"))
	strict, _ := testShield(t, Config{Strict: true, Brands: brands})
	spoof := []byte(ace(t, "zvоrkel.invalid"))
	if d, _, _ := strict.Decide(spoof); d != Blocked {
		t.Fatal("look-alike passed in 高安全模式")
	}
	strict.Apply(Control{Rev: 1, AllowExperimental: true})
	if d, _, _ := strict.Decide(spoof); d != Allowed {
		t.Fatal("高安全模式 offers no undo for a look-alike block")
	}
}

// Owners are compared normalized, and brands that look alike share their owners.
func TestBrandOwnersNormalizedAndMerged(t *testing.T) {
	brands, err := ParseBrands([]byte("zvorkel Zvorkel.example\nzvorke1 zvorkel.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := testShield(t, Config{Brands: brands})
	for _, name := range []string{"zvоrkel.zvorkel.example", "zvоrkel.zvorkel.test"} {
		if d, _, _ := s.Decide([]byte(ace(t, name))); d != Passed {
			t.Errorf("%s: the brand's own domain blocked: %v", name, d)
		}
	}
}

// The personal shield checks look-alikes in subdomain labels too, and its memory ages out without traffic.
func TestPersonalSubdomainAndSweep(t *testing.T) {
	s, now := testShield(t, Config{Personal: lastTwo})
	s.Decide([]byte("zvorkelschool.example"))
	if d, _, _ := s.Decide([]byte(ace(t, "zvоrkelschool.attacker.test"))); d != Blocked {
		t.Fatal("look-alike in a subdomain label passed")
	}
	*now += personalMillis + 1
	s.Stats()
	for _, e := range s.mine.entries {
		if e.at != 0 {
			t.Fatal("an entry outlived 24 h")
		}
	}
}

// SYNs that never carry data stop costing the slow path once they are 10 s old.
func TestFreshFlowsPruned(t *testing.T) {
	s, now := testShield(t, Config{})
	for i := range 20 {
		s.Outbound(tcpPacket(device4, server4, uint16(41000+i), 443, 1, 0, tcpSYN, nil))
	}
	*now += freshMillis + 1
	s.Outbound(tcpPacket(device4, server4, 50040, 443, 1, 1, tcpACK, make([]byte, 100)))
	if s.tcp.freshN.Load() != 0 {
		t.Fatalf("%d fresh entries kept", s.tcp.freshN.Load())
	}
}

// Concurrent 放行 readers never see an empty set while Apply rebuilds it.
func TestApplySwapsAllowedWhole(t *testing.T) {
	s, _ := testShield(t, Config{})
	s.Apply(Control{Rev: 1, Allowed: pairs(s, 7)})
	done := make(chan bool)
	go func() {
		for i := range 2000 {
			s.Apply(Control{Rev: int64(2 + i), Allowed: pairs(s, 7)})
		}
		close(done)
	}()
	for {
		select {
		case <-done:
			return
		default:
			if !s.isAllowed(s.set.Load(), 7) {
				t.Fatal("放行 briefly missing")
			}
		}
	}
}

// Lead CHANGES on dc3318f: right after a block, a passing connection on the same socket pair is judged on its own,
// and the blocked connection's retransmissions stay dropped at +6, +12 and +18 s (the window slides), even after
// many other connections were decided in between.
func TestQUICBlockedConnectionSlidingWindow(t *testing.T) {
	s, now := testShield(t, Config{})
	listed := quicFirstFlight(t, "googleads.g.doubleclick.net", quic.Version1, false)
	passed := quicFirstFlight(t, "www.example.org", quic.Version1, false)
	// A two-datagram flight: its first datagram alone is not a whole hello, so only the remembered block drops it
	// when it is retransmitted (re-opened, it would be forwarded with part of the hello).
	split := quicFirstFlight(t, "pq.googleads.g.doubleclick.net", quic.Version1, true)
	if len(split) < 2 {
		t.Fatalf("the post-quantum flight has %d datagrams", len(split))
	}
	send := func(port uint16, d []byte) Verdict { return s.Outbound(udpPacket(device6, server6, port, 443, d)) }
	block := func(port uint16, flight [][]byte) {
		t.Helper()
		var last Verdict
		for _, d := range flight {
			if last = send(port, d); last == Drop {
				return
			}
		}
		t.Fatalf("listed connection on port %d passed", port)
	}
	block(61000, listed)
	for _, d := range passed {
		if send(61000, d) != Forward {
			t.Fatal("a passing connection on the same socket pair was dropped")
		}
	}
	block(61001, split)
	s.mu.Lock()
	for i := range quicDecided + 44 { // pressure: more passed decisions than the table holds
		s.quic.decide(uint64(i)+1<<40, *now, false)
	}
	s.mu.Unlock()
	for at := uint32(6000); at <= 18000; at += 6000 {
		*now += 6000
		if send(61000, listed[0]) != Drop {
			t.Fatalf("retransmission at +%d ms passed", at)
		}
		if send(61001, split[0]) != Drop {
			t.Fatalf("the two-datagram flight's first datagram at +%d ms passed", at)
		}
	}
	if g := s.Stats().Gates["quic"]; g.Blocked != 2 || g.Checked != 3 {
		t.Fatalf("%+v", g)
	}
}

// C5 keeps the strongest link of an alias chain: a counted-only question or an earlier counted hop never hides a
// verified cloaking zone behind it (an update listing a first-party name as documented must not turn its block into
// a count).
func TestAliasChainStrongestLink(t *testing.T) {
	answer := func(question string, chain ...string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(question), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		b.StartAnswers()
		owner := question
		for _, target := range chain {
			b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: dnsmessage.ClassINET},
				dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)})
			owner = target
		}
		msg, _ := b.Finish()
		return msg
	}
	c := &trackerdata.Catalog{
		Services: []trackerdata.Service{
			{ID: 1, Name: "counted", Category: trackerdata.Analytics, Tier: trackerdata.TierDocumented,
				Suffixes: []string{"first.shop.example", "cdn-hop.example"}},
			{ID: 2, Name: "verified", Category: trackerdata.Analytics, Tier: trackerdata.TierVerified,
				Suffixes: []string{"collect.cloak-v.example"}},
		},
		Cloak: []trackerdata.CloakTarget{{Suffix: "cloak-v.example", Service: 2}},
	}
	for _, tc := range []struct {
		question string
		chain    []string
		block    bool
	}{
		{"first.shop.example.", []string{"x.cdn-hop.example.", "y.cloak-v.example."}, true},
		{"m.shop.example.", []string{"x.cdn-hop.example.", "y.cloak-v.example."}, true},
		{"first.shop.example.", []string{"y.cloak-v.example."}, true},
		{"first.shop.example.", []string{"x.cdn-hop.example."}, false},
		{"m.shop.example.", []string{"x.cdn-hop.example."}, false},
	} {
		s := New(Config{Catalog: c, Version: 1, CNAME: true})
		if block, service := s.AnswerVerdict(answer(tc.question, tc.chain...)); block != tc.block || block && service != 2 {
			t.Errorf("%s → %v: block %v, service %d", tc.question, tc.chain, block, service)
		}
	}
}

// Every built-in cloak target of a verified service is also a verified name of that service (the suffix or a parent
// of it), so the update floor on verified suffixes keeps covering cloak.json.
func TestBuiltinVerifiedCloakTargetsListed(t *testing.T) {
	b := trackerdata.Builtin()
	n := 0
	for _, target := range b.Cloak {
		sv := b.Service(target.Service)
		if sv == nil || !sv.Verified() {
			continue
		}
		n++
		covered := false
		for parent := range trackerdata.Suffixes(target.Suffix) {
			covered = covered || slices.Contains(sv.Suffixes, parent)
		}
		if !covered {
			t.Errorf("cloak target %s of verified service %d is not one of its verified suffixes", target.Suffix, sv.ID)
		}
	}
	if n == 0 {
		t.Fatal("no verified cloak target in the built-in")
	}
}

// A remembered 放行 is an (id, name) pair checked against the catalogue in force: a renamed (reused) id or an
// unknown one stays blocked, the matching name 放行s, and a bare id (the form before pairs) 放行s nothing. A catalogue
// swapped in live re-checks the pairs.
func TestAllowedPairs(t *testing.T) {
	catalog := func(name string) *trackerdata.Catalog {
		return &trackerdata.Catalog{Services: []trackerdata.Service{{ID: 5, Name: name, Category: trackerdata.Analytics,
			Tier: trackerdata.TierVerified, Suffixes: []string{"collect.pair-test.example"}}}}
	}
	s, _ := testShield(t, Config{Catalog: catalog("Tracker A"), Version: 1})
	decide := func() Decision {
		d, _, _ := s.Decide([]byte("collect.pair-test.example"))
		return d
	}
	apply := func(rev int64, js string) {
		t.Helper()
		var c Control
		if err := json.Unmarshal([]byte(js), &c); err != nil {
			t.Fatal(err)
		}
		c.Rev = rev
		if !s.Apply(c) {
			t.Fatal("not applied")
		}
	}
	apply(1, `{"allowed":[{"id":5,"name":"Tracker A"}]}`)
	if decide() != Allowed {
		t.Fatal("a matching pair did not 放行")
	}
	s.SetCatalog(catalog("Tracker B"), 2) // the id now names another service
	if decide() != Blocked {
		t.Fatal("a reused id carried the 放行 over")
	}
	s.SetCatalog(catalog("Tracker A"), 3)
	if decide() != Allowed {
		t.Fatal("the pair was not re-checked against the catalogue in force")
	}
	apply(2, `{"allowed":[{"id":5,"name":"Tracker B"}]}`)
	if decide() != Blocked {
		t.Fatal("a pair naming another service 放行ed")
	}
	apply(3, `{"allowed":[{"id":6,"name":"Tracker A"},{"id":5}]}`)
	if decide() != Blocked {
		t.Fatal("an unknown id or a nameless pair 放行ed")
	}
	apply(4, `{"allowed":[5]}`)
	if decide() != Blocked {
		t.Fatal("a bare id 放行ed (must fail closed)")
	}
	// This connection's 放行: a pair is checked like a remembered one; a bare id from the report counts only until a
	// catalogue is swapped in live (the shields above have swapped: a fresh one shows the bare form).
	apply(5, `{"session":[{"id":5,"name":"Tracker A"}]}`)
	if decide() != Allowed {
		t.Fatal("a session pair ignored")
	}
	s.SetCatalog(catalog("Tracker B"), 4)
	if decide() != Blocked {
		t.Fatal("a session pair carried over to a reused id")
	}
	apply(6, `{"session":[5]}`) // re-sent after the swap: the bare id came from the old report
	if decide() != Blocked {
		t.Fatal("a bare session id counted after a live swap")
	}
	fresh, _ := testShield(t, Config{Catalog: catalog("Tracker A"), Version: 1})
	fresh.Apply(Control{Rev: 1, Session: []ServiceRef{{ID: 5, Bare: true}}})
	if d, _, _ := fresh.Decide([]byte("collect.pair-test.example")); d != Allowed {
		t.Fatal("a bare session id ignored before any swap")
	}
	// Over the cap a list is dropped whole: MaxAllowed+1 session pairs (a Go caller, past the decoder's count).
	over := make([]ServiceRef, MaxAllowed+1)
	for i := range over {
		over[i] = ServiceRef{ID: 5, Name: "Tracker B"}
	}
	s.Apply(Control{Rev: 7, Session: over})
	if decide() != Blocked {
		t.Fatal("a session list over MaxAllowed applied")
	}
	s.Apply(Control{Rev: 8, Session: over[:MaxAllowed]})
	if decide() != Allowed {
		t.Fatal("a session list at MaxAllowed ignored")
	}
	var c Control
	if json.Unmarshal([]byte(`{"allowed":["x"]}`), &c) == nil {
		t.Fatal("a string accepted as a 放行")
	}
}

// A 放行 of one verified service in an alias chain never lets another verified service's zone through, whatever the
// order of the links.
func TestAliasChainAllowedLinkHidesNothing(t *testing.T) {
	answer := func(chain ...string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("m.shop.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		b.StartAnswers()
		owner := "m.shop.example."
		for _, target := range chain {
			b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: dnsmessage.ClassINET},
				dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)})
			owner = target
		}
		msg, _ := b.Finish()
		return msg
	}
	c := &trackerdata.Catalog{Services: []trackerdata.Service{
		{ID: 1, Name: "A", Category: trackerdata.Analytics, Tier: trackerdata.TierVerified, Suffixes: []string{"a-zone.example"}},
		{ID: 2, Name: "B", Category: trackerdata.Analytics, Tier: trackerdata.TierVerified, Suffixes: []string{"b-zone.example"}},
	}}
	s := New(Config{Catalog: c, Version: 1, CNAME: true})
	s.Apply(Control{Rev: 1, Allowed: pairs(s, 1)})
	for _, chain := range [][]string{{"x.a-zone.example.", "y.b-zone.example."}, {"y.b-zone.example.", "x.a-zone.example."}} {
		if block, service := s.AnswerVerdict(answer(chain...)); !block || service != 2 {
			t.Errorf("%v: block %v, service %d", chain, block, service)
		}
	}
	if block, _ := s.AnswerVerdict(answer("x.a-zone.example.")); block {
		t.Error("the 放行ed service alone was blocked")
	}
}

// The 放行 bits are bound to the set they were checked against: a reader that took its match from the old set and
// loads the bits after a live swap is allowed nothing, so a pair valid in the new catalogue never 放行s the old
// catalogue's service with that id.
func TestAllowedBoundToSet(t *testing.T) {
	catalog := func(name string) *trackerdata.Catalog {
		return &trackerdata.Catalog{Services: []trackerdata.Service{{ID: 5, Name: name, Category: trackerdata.Analytics,
			Tier: trackerdata.TierVerified, Suffixes: []string{"collect.pair-test.example"}}}}
	}
	s, _ := testShield(t, Config{Catalog: catalog("Tracker A"), Version: 1})
	s.Apply(Control{Rev: 1, Allowed: []ServiceRef{{ID: 5, Name: "Tracker B"}}})
	old := s.set.Load().lookup([]byte("collect.pair-test.example")) // a reader mid-decision under the old set
	s.SetCatalog(catalog("Tracker B"), 2)
	if d, _, _ := s.decideMatch(old, false); d != Blocked {
		t.Fatalf("a match from the old set was %v under the new set's 放行", d)
	}
	if d, _, _ := s.Decide([]byte("collect.pair-test.example")); d != Allowed {
		t.Fatalf("the new set's own match: %v", d)
	}
}

// A 放行 list counts while it decodes: tiny elements past MaxAllowed are scanned, not kept, so a control message at
// the byte cap cannot decode into tens of thousands of refs; a list at the cap is kept, one over is dropped whole.
func TestServiceRefsDecodeBounded(t *testing.T) {
	build := func(field, elem string, n int) []byte {
		var b bytes.Buffer
		b.WriteString(`{"rev":1,"pause":60,"` + field + `":[`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(elem)
		}
		b.WriteString(`]}`)
		return b.Bytes()
	}
	for _, tc := range []struct{ field, elem string }{{"session", "1"}, {"allowed", "{}"}} {
		msg := build(tc.field, tc.elem, 128<<10/(len(tc.elem)+1)) // ~128 KiB of tiny elements
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		var c Control
		err := json.Unmarshal(msg, &c)
		runtime.ReadMemStats(&after)
		if err != nil || c.Pause != 60 || len(c.Session)+len(c.Allowed) != 0 {
			t.Fatalf("%s: %v, pause %d, %d + %d refs kept", tc.field, err, c.Pause, len(c.Session), len(c.Allowed))
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 4<<20 {
			t.Errorf("%s: %d bytes allocated decoding %d bytes", tc.field, alloc, len(msg))
		}
		var at Control
		if err := json.Unmarshal(build(tc.field, tc.elem, MaxAllowed), &at); err != nil || len(at.Session)+len(at.Allowed) != MaxAllowed {
			t.Fatalf("%s: a list at the cap: %v", tc.field, err)
		}
	}
	var c Control
	for _, bad := range []string{`{"session":{}}`, `{"allowed":"x"}`, `{"session":[1,`} {
		if json.Unmarshal([]byte(bad), &c) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if err := json.Unmarshal([]byte(`{"allowed":null,"session":[]}`), &c); err != nil || c.Allowed != nil || len(c.Session) != 0 {
		t.Fatalf("null and empty lists: %v", err)
	}
}
