//go:build fieldlab && advlab

package probe

import (
	"net/netip"
	"testing"
	"time"
)

// The GFW profile's QUIC rules, as Zohaib et al. (USENIX Security 2025) measured them: a listed name blocks the
// (client IP, server IP, server port) triple's UDP for 180 s from any source port (so a spoofed Initial blocks the
// real client too), a flow whose first datagram is not an Initial is not read, a flow from a source port at most the
// destination port is not inspected, and flow state lasts 60 s.
func TestGFWQUICZohaib(t *testing.T) {
	rules := GFW(nil, []string{"relay.test"}, 1).Rules
	t0 := time.Unix(1000, 0)
	udp := func(c *Censor, from netip.AddrPort, payload []byte, at time.Time) Verdict {
		return c.Packet(ipv4(protoUDP, from, serverEnd, 0, 0, payload), true, at)
	}
	shortHeader := append([]byte{0x40}, randomBytes(40, 9)...)

	t.Run("residual block from any source port, spoofed", func(t *testing.T) {
		c := NewCensor(rules)
		defer c.Close()
		spoofed := netip.AddrPortFrom(clientEnd.Addr(), 50000) // the censor sees the client's address
		if v := udp(c, spoofed, quicInitial(t, "relay.test"), t0); v != Drop {
			t.Fatalf("a listed Initial: %v, want drop", v)
		}
		real := netip.AddrPortFrom(clientEnd.Addr(), 51234)
		if v := udp(c, real, quicInitial(t, "other.test"), t0.Add(time.Second)); v != Drop {
			t.Fatalf("the client's own new flow during the residual block: %v, want drop", v)
		}
		if v := tcpFlow(c, real, clientHello(t, "relay.test"), t0.Add(time.Second)); v != Pass {
			t.Fatalf("TCP to the same port during the QUIC residual block: %v, want pass", v)
		}
		other := netip.AddrPortFrom(netip.MustParseAddr("10.201.0.9"), 51234)
		if v := udp(c, other, quicInitial(t, "other.test"), t0.Add(time.Second)); v != Pass {
			t.Fatalf("another client during the block: %v, want pass", v)
		}
		later := netip.AddrPortFrom(clientEnd.Addr(), 52000)
		if v := udp(c, later, quicInitial(t, "other.test"), t0.Add(181*time.Second)); v != Pass {
			t.Fatalf("after 180 s: %v, want pass", v)
		}
	})
	t.Run("first datagram not an Initial", func(t *testing.T) {
		c := NewCensor(rules)
		defer c.Close()
		if v := udp(c, clientEnd, shortHeader, t0); v != Pass {
			t.Fatalf("a short-header first datagram: %v", v)
		}
		if v := udp(c, clientEnd, quicInitial(t, "relay.test"), t0.Add(time.Second)); v != Pass {
			t.Fatalf("a listed Initial later in a flow that began otherwise: %v, want pass", v)
		}
	})
	t.Run("port exemption", func(t *testing.T) {
		c := NewCensor(rules)
		defer c.Close()
		low := netip.AddrPortFrom(clientEnd.Addr(), serverEnd.Port()) // source port = destination port
		if v := udp(c, low, quicInitial(t, "relay.test"), t0); v != Pass {
			t.Fatalf("source port <= destination port: %v, want pass", v)
		}
		if v := udp(c, netip.AddrPortFrom(clientEnd.Addr(), 444), quicInitial(t, "relay.test"), t0); v != Drop {
			t.Fatalf("source port above the destination port: %v, want drop", v)
		}
	})
	t.Run("flow state 60 s", func(t *testing.T) {
		c := NewCensor(rules)
		defer c.Close()
		if v := udp(c, clientEnd, quicInitial(t, "other.test"), t0); v != Pass {
			t.Fatalf("an unlisted Initial: %v", v)
		}
		if v := udp(c, clientEnd, shortHeader, t0.Add(61*time.Second)); v != Pass {
			t.Fatalf("a running connection's datagram after 60 s idle (a new flow, not an Initial): %v", v)
		}
		if v := udp(c, clientEnd, quicInitial(t, "relay.test"), t0.Add(62*time.Second)); v != Pass {
			t.Fatalf("a listed Initial in that flow, decided on its short-header datagram: %v, want pass", v)
		}
		fresh := netip.AddrPortFrom(clientEnd.Addr(), 41000)
		udp(c, fresh, quicInitial(t, "other.test"), t0)
		if v := udp(c, fresh, quicInitial(t, "relay.test"), t0.Add(30*time.Second)); v != Pass {
			t.Fatalf("within 60 s the flow is decided: %v, want pass", v)
		}
		if v := udp(c, fresh, quicInitial(t, "relay.test"), t0.Add(91*time.Second)); v != Drop {
			t.Fatalf("a listed Initial after 60 s idle starts a new flow: %v, want drop", v)
		}
	})
}
