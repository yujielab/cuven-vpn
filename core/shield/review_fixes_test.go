package shield

import (
	"testing"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"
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
