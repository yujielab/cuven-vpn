package shield

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

func TestTLSBlockOneSegment(t *testing.T) {
	for _, addrs := range [][2][]byte{{device4, server4}, {device6, server6}} {
		s, _ := testShield(t, Config{})
		hello := realHello(t, "App-Measurement.com.", false)
		segment := tcpPacket(addrs[0], addrs[1], 50000, 443, 1000, 7000, tcpACK|tcpPSH, hello)
		if v := s.Outbound(segment); v != Forward {
			t.Fatalf("verdict %v: the completing segment is rewritten, not dropped", v)
		}
		var p pkt
		if !parse(segment, &p) || p.flags != tcpRST|tcpACK || p.seq != 1000 || !checksumOK(segment) {
			t.Fatalf("segment not rewritten into a valid reset: flags %x seq %d", p.flags, p.seq)
		}
		if bytes.Contains(segment, []byte("measurement")) || !bytes.Equal(p.payload(), make([]byte, len(hello))) {
			t.Fatal("the rewritten segment still carries the hello")
		}
		out := devicePackets(s)
		if len(out) != 1 {
			t.Fatalf("%d device packets", len(out))
		}
		var r pkt
		if !parse(out[0], &r) || r.flags != tcpRST|tcpACK || r.seq != 7000 || r.ack != 1000+uint32(len(hello)) ||
			r.sport != 443 || r.dport != 50000 || !bytes.Equal(r.src(), addrs[1]) || !checksumOK(out[0]) {
			t.Fatalf("bad device reset: %+v", r)
		}
		// The device's retransmission of the blocked flow never passes.
		retry := tcpPacket(addrs[0], addrs[1], 50000, 443, 1000, 7000, tcpACK|tcpPSH, hello)
		if v := s.Outbound(retry); v != Drop {
			t.Fatal("retransmission passed")
		}
		st := s.Stats()
		if g := st.Gates["tls"]; g.Blocked != 1 || g.Checked != 1 || st.Categories["analytics"] != 1 || len(st.ByService) != 1 {
			t.Fatalf("stats %+v", st)
		}
	}
}

func TestTLSPassesUnlistedAndNeverBlock(t *testing.T) {
	s, _ := testShield(t, Config{SessionHosts: []string{"relay.app-measurement.com"}})
	for _, name := range []string{"example.org", "speed.cloudflare.com", "relay.app-measurement.com", ""} {
		hello := realHello(t, name, false)
		segment := tcpPacket(device4, server4, 50001, 443, 1, 1, tcpACK, hello)
		original := bytes.Clone(segment)
		if v := s.Outbound(segment); v != Forward || !bytes.Equal(segment, original) {
			t.Fatalf("%q: changed or dropped", name)
		}
	}
	st := s.Stats().Gates["tls"]
	// The session's own host under a listed zone is Allowed; the hello without a name is unchecked.
	if st.Checked != 3 || st.Allowed != 1 || st.Unchecked != 1 || st.Blocked != 0 {
		t.Fatalf("%+v", st)
	}
	if len(devicePackets(s)) != 0 {
		t.Fatal("device packets for passed flows")
	}
}

// A post-quantum hello spans segments; they arrive out of order. Segments pass until the one completing the hello,
// which is the one rewritten: the server never holds a complete ClientHello.
func TestTLSBlockOutOfOrderSegments(t *testing.T) {
	hello := realHello(t, "inapps.appsflyer.com", true)
	if len(hello) < 1200 {
		t.Skipf("hello of %d bytes fits one segment", len(hello))
	}
	cut := []int{0, 500, 1000, len(hello)}
	seg := func(i int) []byte {
		return tcpPacket(device4, server4, 50002, 443, 5000+uint32(cut[i]), 1, tcpACK, hello[cut[i]:cut[i+1]])
	}
	s, _ := testShield(t, Config{})
	for _, i := range []int{0, 2} {
		packet := seg(i)
		original := bytes.Clone(packet)
		if v := s.Outbound(packet); v != Forward || !bytes.Equal(packet, original) {
			t.Fatalf("segment %d changed before the hello completed", i)
		}
	}
	completing := seg(1)
	if v := s.Outbound(completing); v != Forward {
		t.Fatal(v)
	}
	var p pkt
	parse(completing, &p)
	if p.flags&tcpRST == 0 || p.seq != 5500 {
		t.Fatal("the completing segment was not rewritten into a reset")
	}
	if s.Stats().Gates["tls"].Blocked != 1 || s.tcp.active.Load() != 0 {
		t.Fatal("not blocked, or stash kept")
	}
}

func TestTLSStashBounds(t *testing.T) {
	hello := realHello(t, "inapps.appsflyer.com", true)
	s, now := testShield(t, Config{})
	// The first segment opens a stash; nothing follows for 2 s: the hello is unchecked.
	s.Outbound(tcpPacket(device4, server4, 50003, 443, 1, 1, tcpACK, hello[:300]))
	*now += stashMillis + 1
	s.Outbound(tcpPacket(device4, server4, 50004, 443, 1, 1, tcpACK, hello[:300]))
	if g := s.Stats().Gates["tls"]; g.Unchecked != 1 {
		t.Fatalf("%+v", g)
	}
	// More than four segments: unchecked.
	s2, _ := testShield(t, Config{})
	for i := range 5 {
		s2.Outbound(tcpPacket(device4, server4, 50005, 443, 1+uint32(i*10), 1, tcpACK, hello[i*10:i*10+10]))
	}
	if g := s2.Stats().Gates["tls"]; g.Unchecked != 1 || s2.tcp.active.Load() != 0 {
		t.Fatalf("%+v", g)
	}
	// A reset of a stashed flow frees the stash.
	s3, _ := testShield(t, Config{})
	s3.Outbound(tcpPacket(device4, server4, 50006, 443, 1, 1, tcpACK, hello[:300]))
	s3.Outbound(tcpPacket(device4, server4, 50006, 443, 301, 1, tcpRST, nil))
	if s3.tcp.active.Load() != 0 {
		t.Fatal("stash kept after a reset")
	}
}

func TestHTTPHost(t *testing.T) {
	s, _ := testShield(t, Config{})
	block := tcpPacket(device4, server4, 50010, 80, 1, 1, tcpACK, []byte("POST /collect HTTP/1.1\r\nUser-Agent: x\r\nhost: HM.Baidu.com:80\r\n\r\n"))
	if s.Outbound(block); block[20+13] != tcpRST|tcpACK {
		t.Fatal("listed Host not blocked")
	}
	pass := tcpPacket(device4, server4, 50011, 80, 1, 1, tcpACK, []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	if v := s.Outbound(pass); v != Forward || pass[20+13] != tcpACK {
		t.Fatal("unlisted Host touched")
	}
	connect := tcpPacket(device4, server4, 50012, 8080, 1, 1, tcpACK, []byte("CONNECT api.mixpanel.com:443 HTTP/1.1\r\n\r\n"))
	if s.Outbound(connect); connect[20+13] != tcpRST|tcpACK {
		t.Fatal("CONNECT target not blocked")
	}
	if g := s.Stats().Gates["http"]; g.Blocked != 2 || g.Checked != 3 {
		t.Fatalf("%+v", g)
	}
	for _, head := range []string{"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", "GET / HTTP/1.1"} {
		if host, ok := httpHost([]byte(head)); ok {
			t.Errorf("%q: host %q", head, host)
		}
	}
}

func TestControl(t *testing.T) {
	hello := realHello(t, "api.mixpanel.com", false)
	try := func(s *Shield, port uint16) Decision {
		seg := tcpPacket(device4, server4, port, 443, 1, 1, tcpACK, hello)
		s.Outbound(seg)
		if seg[20+13]&tcpRST != 0 {
			return Blocked
		}
		return Allowed
	}
	s, now := testShield(t, Config{})
	id := s.set.Load().lookup([]byte("api.mixpanel.com")).service
	if !s.Apply(Control{Rev: 1, Pause: 9999}) || s.Stats().PauseSeconds != MaxPauseSeconds {
		t.Fatal("pause not capped")
	}
	if try(s, 1) != Allowed {
		t.Fatal("paused shield blocked")
	}
	*now += MaxPauseSeconds*1000 + 1
	if try(s, 2) != Blocked {
		t.Fatal("pause outlived its cap")
	}
	if s.Apply(Control{Rev: 1, Allowed: pairs(s, id)}) {
		t.Fatal("an old revision applied")
	}
	s.Apply(Control{Rev: 2, Allowed: pairs(s, id)})
	if try(s, 3) != Allowed || s.Stats().Gates["tls"].Allowed != 2 {
		t.Fatal("放行 ignored")
	}
	s.Apply(Control{Rev: 3})
	if try(s, 4) != Blocked {
		t.Fatal("放行 kept after being withdrawn")
	}

	strict, _ := testShield(t, Config{Strict: true})
	strict.Apply(Control{Rev: 1, Pause: 600, Allowed: pairs(s, id)})
	if try(strict, 5) != Blocked || strict.Stats().State != "on" {
		t.Fatal("高安全模式 honoured a pause or a remembered 放行")
	}
	strict.Apply(Control{Rev: 2, Session: []ServiceRef{{ID: id, Bare: true}}})
	if try(strict, 6) != Allowed {
		t.Fatal("高安全模式 ignored this connection's 放行")
	}
	strict.Apply(Control{Rev: 3, Clear: true})
	if st := strict.Stats(); st.Gates["tls"].Blocked != 0 || len(st.ByService) != 0 {
		t.Fatal("clear kept counts")
	}
}

func TestDNSInPlace(t *testing.T) {
	query := func(name string, edns bool) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		if edns {
			b.StartAdditionals()
			var h dnsmessage.ResourceHeader
			h.SetEDNS0(1232, 0, false)
			b.OPTResource(h, dnsmessage.OPTResource{})
		}
		msg, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	s, _ := testShield(t, Config{DNSInPlace: true})
	for _, edns := range []bool{false, true} {
		packet := udpPacket(device4, []byte{8, 8, 8, 8}, 53000, 53, query("Ulogs.Umeng.com.", edns))
		if v := s.Outbound(packet); v != Drop {
			t.Fatal("listed query forwarded")
		}
		out := devicePackets(s)
		if len(out) != 1 || !checksumOK(out[0]) {
			t.Fatal("no valid answer")
		}
		var p pkt
		parse(out[0], &p)
		if !bytes.Equal(p.src(), []byte{8, 8, 8, 8}) || p.sport != 53 || p.dport != 53000 {
			t.Fatal("answer not from the queried server")
		}
		var parser dnsmessage.Parser
		h, err := parser.Start(p.payload())
		if err != nil || h.ID != 0x4242 || !h.Response || h.RCode != dnsmessage.RCodeSuccess || !h.RecursionDesired {
			t.Fatalf("header %+v %v", h, err)
		}
		q, err := parser.Question()
		if err != nil || q.Name.String() != "Ulogs.Umeng.com." {
			t.Fatalf("question %v %v (case must be echoed)", q, err)
		}
		parser.SkipAllQuestions()
		if answers, _ := parser.AllAnswers(); len(answers) != 0 {
			t.Fatal("answers in NODATA")
		}
		auth, err := parser.AllAuthorities()
		if err != nil || len(auth) != 1 || auth[0].Header.Type != dnsmessage.TypeSOA {
			t.Fatalf("authority %v %v", auth, err)
		}
		extra, err := parser.AllAdditionals()
		if err != nil || (len(extra) == 1) != edns {
			t.Fatalf("EDNS echo %v %v", extra, err)
		}
	}
	pass := udpPacket(device4, []byte{8, 8, 8, 8}, 53001, 53, query("example.org.", false))
	if v := s.Outbound(pass); v != Forward {
		t.Fatal("unlisted query dropped")
	}
	off, _ := testShield(t, Config{})
	if v := off.Outbound(udpPacket(device4, []byte{8, 8, 8, 8}, 53002, 53, query("ulogs.umeng.com.", false))); v != Forward {
		t.Fatal("DNS answered in place while the layer is off")
	}
}

func TestCNAMECloaking(t *testing.T) {
	answer := func(question string, chain ...string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true, RecursionDesired: true, RecursionAvailable: true})
		b.EnableCompression()
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(question), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		b.StartAnswers()
		owner := question
		for _, target := range chain {
			b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)})
			owner = target
		}
		b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}})
		msg, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	s, _ := testShield(t, Config{CNAME: true})
	cloaked := udpPacket([]byte{8, 8, 8, 8}, device4, 53, 53010, answer("metrics.shop.example.", "shop.example.sc.omtrdc.net."))
	if v := s.Inbound(cloaked); v != Drop {
		t.Fatal("cloaked answer passed")
	}
	out := devicePackets(s)
	if len(out) != 1 || !checksumOK(out[0]) {
		t.Fatal("no replacement answer")
	}
	var p pkt
	parse(out[0], &p)
	if !bytes.Equal(p.src(), []byte{8, 8, 8, 8}) || p.dport != 53010 {
		t.Fatal("replacement not along the answer's direction")
	}
	long := answer("a.shop.example.", "b.cdn.example.", "c.cdn.example.", "d.cdn.example.", "x.edge.adobedc.net.")
	if v := s.Inbound(udpPacket([]byte{8, 8, 8, 8}, device4, 53, 53011, long)); v != Drop {
		t.Fatal("a three-hop chain into a cloak zone passed")
	}
	for _, msg := range [][]byte{
		answer("www.example.org.", "example.org.cdn.cloudflare.net."),
		answer("open.weixin.qq.com.", "x.gdt.qq.com."), // the question is never-block
	} {
		if v := s.Inbound(udpPacket([]byte{8, 8, 8, 8}, device4, 53, 53012, msg)); v != Forward {
			t.Fatal("clean or never-block chain dropped")
		}
	}
	var chain []string
	for i := range maxAliasLinks + 1 {
		chain = append(chain, strings.Repeat("a", i+1)+".cdn.example.")
	}
	chain = append(chain, "z.omtrdc.net.")
	if v := s.Inbound(udpPacket([]byte{8, 8, 8, 8}, device4, 53, 53013, answer("q.example.", chain...))); v != Forward {
		t.Fatal("a chain over the link bound was judged")
	}
	if g := s.Stats().Gates["cname"]; g.Blocked != 2 || s.Stats().Categories["cloaked"]+s.Stats().Categories["analytics"] != 2 {
		t.Fatalf("%+v %v", g, s.Stats().Categories)
	}
}

// A panic on a slow path moves the shield to the reported fault state, where everything passes (I2).
func TestFaultPasses(t *testing.T) {
	s, _ := testShield(t, Config{})
	s.set.Store(nil)
	hello := realHello(t, "api.mixpanel.com", false)
	seg := tcpPacket(device4, server4, 50020, 443, 1, 1, tcpACK, hello)
	if v := s.Outbound(seg); v != Forward || !s.fault.Load() {
		t.Fatal("no fault")
	}
	s.set.Store(NewSet(promoted(), 1, nil))
	if v := s.Outbound(seg); v != Forward || seg[20+13] != tcpACK || s.Stats().State != "fault" {
		t.Fatal("a faulted shield still judges")
	}
}

// The report carries integers and catalogue codes only: no name reaches it.
func TestStatsHoldNoNames(t *testing.T) {
	s, _ := testShield(t, Config{DNSInPlace: true})
	s.Outbound(tcpPacket(device4, server4, 50030, 443, 1, 1, tcpACK, realHello(t, "inapps.appsflyer.com", false)))
	s.Outbound(tcpPacket(device4, server4, 50031, 443, 1, 1, tcpACK, realHello(t, "example.org", false)))
	for _, text := range []string{s.StatsJSON(), s.RecentJSON()} {
		var v any
		if err := json.Unmarshal([]byte(text), &v); err != nil {
			t.Fatal(err)
		}
		walk(t, v)
		for _, part := range []string{"appsflyer", "example", "93.184"} {
			if strings.Contains(text, part) {
				t.Fatalf("%q in %s", part, text)
			}
		}
	}
	if recent := s.RecentJSON(); !strings.Contains(recent, `"gate":"tls"`) {
		t.Fatal(recent)
	}
}

// walk allows only fixed codes as strings.
func walk(t *testing.T, v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if !codes[k] {
				t.Fatalf("key %q", k)
			}
			walk(t, e)
		}
	case []any:
		for _, e := range x {
			walk(t, e)
		}
	case string:
		if !codes[x] {
			t.Fatalf("string %q", x)
		}
	}
}

var codes = map[string]bool{
	"v": true, "state": true, "strict": true, "version": true, "services": true, "gates": true, "categories": true,
	"byService": true, "uncheckedECH": true, "ownDNS": true, "pauseSeconds": true, "revision": true, "checked": true,
	"blocked": true, "allowed": true, "unchecked": true, "on": true, "paused": true, "fault": true, "service": true,
	"gate": true, "category": true, "agoSeconds": true, "tls": true, "quic": true, "http": true, "dns": true,
	"cname": true, "ads": true, "analytics": true, "attribution": true, "fingerprint": true, "cloaked": true,
	"lookalike": true, "suspect": true, "observed": true,
}

func TestRecentRingAges(t *testing.T) {
	s, now := testShield(t, Config{})
	for i := range ringSize + 5 {
		s.Outbound(tcpPacket(device4, server4, uint16(51000+i), 443, 1, 1, tcpACK, realHello(t, "hm.baidu.com", false)))
	}
	var recent []RingEntry
	json.Unmarshal([]byte(s.RecentJSON()), &recent)
	if len(recent) != ringSize {
		t.Fatalf("%d entries", len(recent))
	}
	*now += ringAgeMillis + 1
	if s.RecentJSON() != "[]" {
		t.Fatal("ring kept entries past 10 minutes")
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.": "example.com", "a_b.example": "a_b.example", "x.y": "x.y",
		"com": "", "": "", "a..b": "", ".a.b": "", "a b.c": "", "ex\x00ample.com": "",
		strings.Repeat("a", 64) + ".com": "",
	} {
		b := []byte(in)
		if got := string(b[:normalize(b)]); got != want {
			t.Errorf("normalize(%q) = %q", in, got)
		}
	}
}

func TestPacketParseRejects(t *testing.T) {
	good := tcpPacket(device4, server4, 1, 2, 3, 4, tcpACK, []byte("x"))
	frag := bytes.Clone(good)
	binary.BigEndian.PutUint16(frag[6:8], 0x2000)
	var p pkt
	for name, b := range map[string][]byte{"fragment": frag, "short": good[:30], "empty": nil, "v5": append([]byte{0x50}, good[1:]...)} {
		if parse(b, &p) {
			t.Errorf("%s parsed", name)
		}
	}
	// Bytes past the IP length (link padding) are not payload.
	padded := append(bytes.Clone(good), 0, 0, 0)
	if !parse(padded, &p) || len(p.payload()) != 1 {
		t.Fatal("trailing bytes read as payload")
	}
}

func BenchmarkOutboundFastPath(b *testing.B) {
	s, _ := testShield(b, Config{DNSInPlace: true})
	data := tcpPacket(device4, server4, 50040, 443, 1, 1, tcpACK, bytes.Repeat([]byte{0x17, 3, 3}, 400))
	udp := udpPacket(device4, server4, 50041, 443, bytes.Repeat([]byte{0x40}, 1200))
	ack := tcpPacket(device4, server4, 50042, 443, 1, 1, tcpACK, nil)
	b.ReportAllocs()
	for b.Loop() {
		s.Outbound(data)
		s.Outbound(udp)
		s.Outbound(ack)
	}
}

func BenchmarkInboundFastPath(b *testing.B) {
	s, _ := testShield(b, Config{CNAME: true})
	data := tcpPacket(server4, device4, 443, 50040, 1, 1, tcpACK, bytes.Repeat([]byte{0x17, 3, 3}, 400))
	b.ReportAllocs()
	for b.Loop() {
		s.Inbound(data)
	}
}

func BenchmarkDecide(b *testing.B) {
	s, _ := testShield(b, Config{})
	name := []byte("sdk.events.collector.example.com")
	b.ReportAllocs()
	for b.Loop() {
		s.Decide(name)
	}
}

func TestFastPathAllocations(t *testing.T) {
	s, _ := testShield(t, Config{DNSInPlace: true, CNAME: true})
	data := tcpPacket(device4, server4, 50040, 443, 1, 1, tcpACK, bytes.Repeat([]byte{0x17, 3, 3}, 400))
	in := tcpPacket(server4, device4, 443, 50040, 1, 1, tcpACK, bytes.Repeat([]byte{0x17, 3, 3}, 400))
	name := []byte("a.example.com") // names live in the shield's slots, never per call
	if a := testing.AllocsPerRun(1000, func() { s.Outbound(data); s.Inbound(in); s.Decide(name) }); a != 0 {
		t.Fatalf("%v allocations", a)
	}
}

// The built-in catalogue blocks only Lab-verified services; documented ones are observed (counted, never blocked).
func TestDocumentedCountsOnly(t *testing.T) {
	s := New(Config{DNSInPlace: true})
	documented := tcpPacket(device4, server4, 57000, 443, 1, 1, tcpACK, realHello(t, "inapps.appsflyer.com", false))
	if v := s.Outbound(documented); v != Forward || documented[20+13] != tcpACK {
		t.Fatal("a documented entry blocked")
	}
	verified := tcpPacket(device4, server4, 57001, 443, 1, 1, tcpACK, realHello(t, "logx.optimizely.com", false))
	if s.Outbound(verified); verified[20+13]&tcpRST == 0 {
		t.Fatal("a verified entry passed")
	}
	g := s.Stats().Gates["tls"]
	if g.Observed != 1 || g.Blocked != 1 {
		t.Fatalf("%+v", g)
	}
	if !s.Listed([]byte("inapps.appsflyer.com")) {
		t.Fatal("a documented name may be exempt (it must stay in the tunnel)")
	}
	query := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, 'i', 'n', 'a', 'p', 'p', 's', 9, 'a', 'p', 'p', 's', 'f', 'l', 'y', 'e', 'r', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if s.Outbound(udpPacket(device4, []byte{8, 8, 8, 8}, 57002, 53, query)) != Forward || s.Stats().Gates["dns"].Observed != 1 {
		t.Fatal("a documented name answered in place")
	}
	if block, _ := s.Verdict([]byte("inapps.appsflyer.com")); block {
		t.Fatal("NameFilter blocked a documented name")
	}
}

// A verified service's documented names are observed, its suffixes blocked.
func TestDocumentedNameInVerifiedService(t *testing.T) {
	c := &trackerdata.Catalog{Services: []trackerdata.Service{{ID: 1, Name: "test", Category: trackerdata.Analytics,
		Tier: trackerdata.TierVerified, Suffixes: []string{"collect.tracker-test.example"}, Documented: []string{"cdn.tracker-test.example"}}}}
	s, _ := testShield(t, Config{Catalog: c, Version: 1})
	if d, _, _ := s.Decide([]byte("collect.tracker-test.example")); d != Blocked {
		t.Fatal("verified name passed")
	}
	if d, _, _ := s.Decide([]byte("x.cdn.tracker-test.example")); d != Observed {
		t.Fatalf("documented name: %v", d)
	}
	if !s.Listed([]byte("cdn.tracker-test.example")) {
		t.Fatal("documented name may be exempt")
	}
}

// Cloak targets block only for a verified service: with the built-in catalogue an alias into a documented service's
// cloaking zone is observed, one into Adobe's (verified) is blocked; a hand-built catalogue where one name is a
// documented suffix of one service and a verified service's cloak target decides the same way in every session.
func TestCloakTiers(t *testing.T) {
	answer := func(question, target string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true})
		b.EnableCompression()
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(question), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		b.StartAnswers()
		b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(question), Class: dnsmessage.ClassINET},
			dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)})
		msg, _ := b.Finish()
		return msg
	}
	s := New(Config{CNAME: true})
	if block, _ := s.AnswerVerdict(answer("m.shop.example.", "x.at-o.net.")); block || s.Stats().Gates["cname"].Observed != 1 {
		t.Fatal("an alias into a documented service's cloaking zone was blocked")
	}
	if block, _ := s.AnswerVerdict(answer("m.shop.example.", "x.sc.omtrdc.net.")); !block {
		t.Fatal("an alias into a verified service's cloaking zone passed")
	}
	c := &trackerdata.Catalog{
		Services: []trackerdata.Service{
			{ID: 1, Name: "documented", Category: trackerdata.Analytics, Tier: trackerdata.TierDocumented, Suffixes: []string{"shared.cloak-test.example"}},
			{ID: 2, Name: "verified", Category: trackerdata.Analytics, Tier: trackerdata.TierVerified, Suffixes: []string{"collect.cloak-test.example"}},
		},
		Cloak: []trackerdata.CloakTarget{{Suffix: "shared.cloak-test.example", Service: 2}},
	}
	for range 20 { // the set's merge must not depend on the order of equal hashes
		hand := New(Config{Catalog: c, Version: 1})
		if block, _ := hand.AnswerVerdict(answer("m.shop.example.", "a.shared.cloak-test.example.")); !block {
			t.Fatal("an alias into a verified service's cloak target passed")
		}
		if d, _, _ := hand.Decide([]byte("a.shared.cloak-test.example")); d != Observed {
			t.Fatalf("a direct connection to the documented suffix: %v", d)
		}
	}
}
