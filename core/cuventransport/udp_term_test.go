package cuventransport

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/quic-go/quic-go/http3"
)

func TestUDPTermPath(t *testing.T) {
	for _, dst := range []string{"192.0.2.9:443", "[2001:db8::1]:8443", "198.51.100.1:1"} {
		want := netip.MustParseAddrPort(dst)
		got, ok := ParseUDPTermPath(UDPTermPath(want))
		if !ok || got != want {
			t.Fatalf("%s: %q parsed as %v %v", dst, UDPTermPath(want), got, ok)
		}
	}
	for _, bad := range []string{
		"/.well-known/masque/udp/example.com/443/", "/.well-known/masque/udp/192.0.2.9/0/",
		"/.well-known/masque/udp/192.0.2.9/443", "/.well-known/masque/udp/192.0.2.9/0443/",
		"/.well-known/masque/udp/192.0.2.9/65536/", "/.well-known/masque/udp/192.0.2.9/443/x",
		"/.well-known/masque/udp/fe80::1%25eth0/443/", "/other/192.0.2.9/443/",
	} {
		if dst, ok := ParseUDPTermPath(bad); ok {
			t.Fatalf("%q parsed as %v", bad, dst)
		}
	}
}

func TestUDPTermCapsules(t *testing.T) {
	var b []byte
	b = AppendUDPTermCapsule(b, 0, []byte("one"))
	b = append(b, 0x40, 0x41, 2, 'x', 'y') // an unknown capsule (type 0x41) is skipped
	b = AppendUDPTermCapsule(b, 2, bytes.Repeat([]byte{7}, 1400))
	parser := http3.NewCapsuleParser(bytes.NewReader(b))
	buf := make([]byte, 2048)
	if id, payload, err := ReadUDPTermCapsule(parser, buf); err != nil || id != 0 || string(payload) != "one" {
		t.Fatalf("first: %d %q %v", id, payload, err)
	}
	if id, payload, err := ReadUDPTermCapsule(parser, buf); err != nil || id != 2 || len(payload) != 1400 {
		t.Fatalf("second: %d %d %v", id, len(payload), err)
	}
	if _, _, err := ReadUDPTermCapsule(parser, buf); err == nil {
		t.Fatal("read past the end")
	}
	if _, _, err := ReadUDPTermCapsule(http3.NewCapsuleParser(bytes.NewReader(AppendUDPTermCapsule(nil, 0,
		make([]byte, 100)))), make([]byte, 50)); err == nil {
		t.Fatal("an oversized capsule was read")
	}
}

// The grant rules: utm only with trm, only on HTTPS/3, only where trm is offered (a loopback upstream).
func TestUDPTermGrant(t *testing.T) {
	ask := ClientFeatures{Negotiates: true, Bits: NegSetOf(NegTrm, NegUtm)}.Header()
	loopback := netip.MustParseAddrPort("127.0.0.1:51820")
	hub := func(upstream netip.AddrPort, offer NegSet) *relayHub {
		return newRelayHub(nil, RelayConfig{Upstream: upstream, Negotiation: Negotiation{Offer: offer}}, HTTPS3Options{}, true)
	}
	both := NegSetOf(NegTrm, NegUtm)
	if _, _, g, _ := hub(loopback, both).negotiate(ask); !g.bits.Has(NegUtm) || !g.bits.Has(NegTrm) {
		t.Fatalf("HTTPS/3, both offered: %v", g.bits)
	}
	if h := hub(loopback, both); h.udpTerm == nil {
		t.Fatal("no egress where utm is offered")
	}
	if _, _, g, _ := hub(loopback, both).negotiateTCP(ask); g.bits.Has(NegUtm) {
		t.Fatalf("TCP carrier granted %v", g.bits)
	}
	if _, _, g, _ := hub(loopback, both).negotiate(ClientFeatures{Negotiates: true, Bits: NegSetOf(NegUtm)}.Header()); g.bits.Has(NegUtm) {
		t.Fatalf("utm without trm asked: %v", g.bits)
	}
	if h := hub(loopback, NegSetOf(NegUtm)); h.negotiation.Offer.Has(NegUtm) || h.udpTerm != nil {
		t.Fatal("utm offered without trm")
	}
	if h := hub(netip.MustParseAddrPort("192.0.2.1:51820"), both); h.negotiation.Offer.Has(NegUtm) {
		t.Fatal("utm offered with a remote upstream")
	}
	if _, _, g, _ := hub(loopback, NegSetOf(NegTrm)).negotiate(ask); g.bits.Has(NegUtm) {
		t.Fatalf("utm granted without the flag: %v", g.bits)
	}
}

var _ UDPTermFlowPath = (*relayFlowIO)(nil)
