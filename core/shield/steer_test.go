package shield

import (
	"bytes"
	"testing"
)

type fakeSteerer struct {
	flows int
	armed bool
}

func (f *fakeSteerer) FlowStarted()                { f.flows++ }
func (f *fakeSteerer) RefusePort(port uint16) bool { return f.armed && port == 853 }
func (f *fakeSteerer) RefuseListed(name []byte) bool {
	return f.armed && bytes.Equal(name, []byte("doh.resolver.example"))
}

// C8 through the Steerer: port 853 and listed DoH hosts are refused with a reset (TCP) or a port unreachable (UDP)
// while the steerer is armed; disarmed, and with no steerer at all, everything passes as before.
func TestSteerer(t *testing.T) {
	f := &fakeSteerer{armed: true}
	s, _ := testShield(t, Config{})
	s.SetSteerer(f)
	syn := tcpPacket(device4, server4, 58000, 853, 100, 0, tcpSYN, nil)
	if s.Outbound(syn) != Drop || f.flows != 1 {
		t.Fatal("SYN to 853 passed")
	}
	if out := devicePackets(s); len(out) != 1 || out[0][33]&tcpRST == 0 {
		t.Fatal("no reset for the refused SYN")
	}
	if s.Outbound(udpPacket(device4, server4, 58001, 853, make([]byte, 1200))) != Drop {
		t.Fatal("DNS over QUIC passed")
	}
	hello := tcpPacket(device4, server4, 58002, 443, 1, 1, tcpACK, realHello(t, "doh.resolver.example", false))
	if s.Outbound(hello); hello[20+13]&tcpRST == 0 {
		t.Fatal("listed DoH host passed")
	}
	other := tcpPacket(device4, server4, 58003, 443, 1, 1, tcpACK, realHello(t, "www.example.org", false))
	if s.Outbound(other); other[20+13]&tcpRST != 0 {
		t.Fatal("an unlisted host was refused")
	}
	st := s.Stats()
	if st.OwnDNS != 3 || st.Gates["tls"].Blocked != 0 {
		t.Fatalf("ownDNS %d, %+v", st.OwnDNS, st.Gates["tls"])
	}
	f.armed = false
	again := tcpPacket(device4, server4, 58004, 443, 1, 1, tcpACK, realHello(t, "doh.resolver.example", false))
	if s.Outbound(again); again[20+13]&tcpRST != 0 || s.Outbound(tcpPacket(device4, server4, 58005, 853, 1, 0, tcpSYN, nil)) != Forward {
		t.Fatal("a disarmed steerer still refused")
	}
	s.SetSteerer(nil)
	if s.Outbound(tcpPacket(device4, server4, 58006, 853, 1, 0, tcpSYN, nil)) != Forward {
		t.Fatal("no steerer, yet port 853 refused")
	}
}

// C8 refusals stop during a pause and this connection's 放行 of the experimental features; they never touch this
// session's own hosts, but do reach names on the never-block floor (public DoH presets are what apps bring along).
func TestSteererParkedAndSessionHosts(t *testing.T) {
	f := &refuseAll{}
	s, _ := testShield(t, Config{SessionHosts: []string{"doh.session.example"}})
	s.SetSteerer(f)
	for _, tc := range []struct {
		name   string
		refuse bool
	}{{"doh.session.example", false}, {"dns.google", true}} {
		hello := tcpPacket(device4, server4, 59000, 443, 1, 1, tcpACK, realHello(t, tc.name, false))
		s.Outbound(hello)
		if (hello[20+13]&tcpRST != 0) != tc.refuse {
			t.Errorf("%s: refused %v", tc.name, !tc.refuse)
		}
	}
	s.Apply(Control{Rev: 1, Pause: 60})
	if s.Outbound(tcpPacket(device4, server4, 59001, 853, 1, 0, tcpSYN, nil)) != Forward {
		t.Fatal("port 853 refused during a pause")
	}
	s.Apply(Control{Rev: 2, AllowExperimental: true})
	hello := tcpPacket(device4, server4, 59002, 443, 1, 1, tcpACK, realHello(t, "dns.google", false))
	if s.Outbound(hello); hello[20+13]&tcpRST != 0 {
		t.Fatal("a DoH host refused after 放行")
	}
}

type refuseAll struct{}

func (refuseAll) FlowStarted()                {}
func (refuseAll) RefusePort(port uint16) bool { return port == 853 }
func (refuseAll) RefuseListed([]byte) bool    { return true }
