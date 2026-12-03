package resolver

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestShadow: each plain query is asked again over the upstream; answers are compared by RCODE and type presence.
func TestShadow(t *testing.T) {
	server := netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 53)
	up := &fakeUpstream{delay: 20 * time.Millisecond}
	s := NewShadow(up, server.Addr())
	defer s.Close()
	exchange := func(id uint16, name string, sys answerSpec) {
		q := clientQuery{id: id, name: name, qtype: dnsmessage.TypeA}.build(t)
		from := netip.AddrPortFrom(dev4, 50000+id)
		s.Outbound(udpPacket(from, server, q))
		a, err := buildAnswer(q, sys)
		if err != nil {
			t.Fatal(err)
		}
		s.Inbound(udpPacket(server, from, a))
	}
	exchange(1, "a.example.", answerSpec{records: 2})                                   // agrees: both have A records
	exchange(2, "b.example.", answerSpec{records: 0})                                   // the system has none: types differ
	exchange(3, "c.example.", answerSpec{records: 1, rcode: dnsmessage.RCodeNameError}) // RCODEs differ
	// A query to another server is never shadowed: its name must not reach the profile's provider.
	other := netip.AddrPortFrom(netip.MustParseAddr("8.8.8.8"), 53)
	s.Outbound(udpPacket(netip.AddrPortFrom(dev4, 1), other, clientQuery{id: 4, name: "d.example.", qtype: dnsmessage.TypeA}.build(t)))
	// A query the system never answers, and a packet that is not DNS, are ignored.
	s.Outbound(udpPacket(netip.AddrPortFrom(dev4, 1), netip.AddrPortFrom(server.Addr(), 443), []byte("x")))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && s.Stats().Compared < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	st := s.Stats()
	if st.Compared != 3 || st.Agreed != 1 || st.TypeDiffer != 1 || st.RCodeDiffer != 1 || st.Skipped != 1 {
		t.Fatalf("stats %+v", st)
	}
	if st.ColdCount != 3 || st.ColdP50Ms < 0 {
		t.Errorf("latency figures %+v", st)
	}
	if up.calls.Load() != 3 {
		t.Errorf("%d shadow queries", up.calls.Load())
	}
}
