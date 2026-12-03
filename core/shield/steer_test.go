package shield

import (
	"bytes"
	"testing"
)

// fakeSteerer models the Steerer contract: RefuseListed is true only for a name on the DoH/HTTPDNS lists
// ("doh.resolver.example" here) while armed. It records every RefuseListed call: until tracker-core carries those
// lists the shield must not ask at all.
type fakeSteerer struct {
	flows  int
	armed  bool
	listed int // RefuseListed calls
}

func (f *fakeSteerer) FlowStarted()                { f.flows++ }
func (f *fakeSteerer) RefusePort(port uint16) bool { return f.armed && port == 853 }
func (f *fakeSteerer) RefuseListed(name []byte) bool {
	f.listed++
	return f.armed && bytes.Equal(name, []byte("doh.resolver.example"))
}

// C8 through the Steerer: port 853 is refused with a reset (TCP) or a port unreachable (UDP) while the steerer is
// armed; no name is refused (the catalogue has no DoH/HTTPDNS list yet); disarmed, and with no steerer at all,
// everything passes as before.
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
	if s.Outbound(hello); hello[20+13]&tcpRST != 0 {
		t.Fatal("a name was refused by C8 without a DoH/HTTPDNS list")
	}
	other := tcpPacket(device4, server4, 58003, 443, 1, 1, tcpACK, realHello(t, "www.example.org", false))
	if s.Outbound(other); other[20+13]&tcpRST != 0 {
		t.Fatal("an unlisted host was refused")
	}
	st := s.Stats()
	if st.OwnDNS != 2 || st.Gates["tls"].Blocked != 0 || f.listed != 0 {
		t.Fatalf("ownDNS %d, %+v, %d RefuseListed calls", st.OwnDNS, st.Gates["tls"], f.listed)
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

// C8 refusals stop during a pause and this connection's 放行 of the experimental features. Passed names, the
// never-block floor and this session's own hosts are never refused by name, even by an armed steerer whose lists
// would name them.
func TestSteererParkedAndSessionHosts(t *testing.T) {
	f := &fakeSteerer{armed: true}
	s, _ := testShield(t, Config{SessionHosts: []string{"doh.resolver.example"}})
	s.SetSteerer(f)
	for i, name := range []string{"doh.resolver.example", "dns.google", "www.example.org", "accounts.google.com"} {
		hello := tcpPacket(device4, server4, uint16(59000+i), 443, 1, 1, tcpACK, realHello(t, name, false))
		if s.Outbound(hello); hello[20+13]&tcpRST != 0 {
			t.Errorf("%s refused", name)
		}
	}
	if f.listed != 0 || s.Stats().OwnDNS != 0 {
		t.Fatalf("%d RefuseListed calls, ownDNS %d", f.listed, s.Stats().OwnDNS)
	}
	if s.Outbound(tcpPacket(device4, server4, 59010, 853, 1, 0, tcpSYN, nil)) != Drop {
		t.Fatal("port 853 passed while armed")
	}
	devicePackets(s)
	s.Apply(Control{Rev: 1, Pause: 60})
	if s.Outbound(tcpPacket(device4, server4, 59011, 853, 1, 0, tcpSYN, nil)) != Forward {
		t.Fatal("port 853 refused during a pause")
	}
	s.Apply(Control{Rev: 2, AllowExperimental: true}) // ends the pause too
	if s.Outbound(udpPacket(device4, server4, 59012, 853, make([]byte, 1200))) != Forward {
		t.Fatal("DNS over QUIC refused after 放行")
	}
}
