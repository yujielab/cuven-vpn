package wg

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
)

// initialView is what a path observer reads from a client's first QUIC Initial: the Initial's address token and the
// ClientHello's pre_shared_key identities (the session tickets offered).
type initialView struct {
	token      []byte
	identities [][]byte
	ok         bool
}

// openInitialView opens the first connection's Initials among datagrams, as anyone on the path can.
func openInitialView(datagrams [][]byte) initialView {
	o := quicinitial.NewOpener()
	var a quicinitial.Assembly
	var f initialView
	for _, d := range datagrams {
		h, ok := quicinitial.ParseLongHeader(d)
		if !ok || h.Type != quicinitial.TypeInitial {
			continue
		}
		res := o.Open(d, &a)
		if res == quicinitial.OtherConnection || res == quicinitial.Invalid {
			continue
		}
		if f.token == nil {
			f.token = bytes.Clone(h.Token)
		}
		if res == quicinitial.Done {
			f.identities, f.ok = pskIdentities(a.Hello())
			return f
		}
	}
	return f
}

// pskIdentities returns the identities of a ClientHello's pre_shared_key extension (RFC 8446 §4.2.11).
func pskIdentities(hello []byte) ([][]byte, bool) {
	if len(hello) < 4+2+32+1 || hello[0] != 1 {
		return nil, false
	}
	b := hello[4+2+32:]
	skip := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := range lenBytes {
			n = n<<8 | int(b[i])
		}
		if len(b) < lenBytes+n {
			return false
		}
		b = b[lenBytes+n:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) || len(b) < 2 {
		return nil, false
	}
	exts := b[2 : 2+int(binary.BigEndian.Uint16(b))]
	var ids [][]byte
	for len(exts) >= 4 {
		typ, n := binary.BigEndian.Uint16(exts), int(binary.BigEndian.Uint16(exts[2:]))
		if len(exts) < 4+n {
			return nil, false
		}
		body := exts[4 : 4+n]
		exts = exts[4+n:]
		if typ != 41 || len(body) < 2 {
			continue
		}
		list := body[2 : 2+int(binary.BigEndian.Uint16(body))]
		for len(list) >= 2 {
			m := int(binary.BigEndian.Uint16(list))
			if len(list) < 2+m+4 {
				break
			}
			ids = append(ids, bytes.Clone(list[2:2+m]))
			list = list[2+m+4:]
		}
	}
	return ids, true
}

// TestAlternateFirstFlightUnlinked pins H2: a session ticket or QUIC address token issued at one relay address never
// appears in the first flight to another. Tunnels on the primary fill the caches; a second one resumes there (the
// control: its first flight carries a ticket and a token, so the caches hold both). Then, on the same caches:
//
//   - direct: a tunnel whose first dial goes to the alternate. Its first Initial must carry no address token and no
//     pre_shared_key identity, although the caches hold the primary's.
//   - failover: a tunnel on the primary whose primary is blackholed, so the session moves to the alternate; the same
//     holds for the alternate's first flight.
func TestAlternateFirstFlightUnlinked(t *testing.T) {
	withAlternates(t, true)
	e := newAltEnv(t)
	e.cfg.SessionCaches = NewSessionCaches()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	session := func(cfg Config) {
		c := failoverOpen(t, ctx, cfg)
		assertPacketRoundTrip(t, ctx, c, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
		time.Sleep(300 * time.Millisecond) // the ticket and NEW_TOKEN follow the handshake
		c.Close()
	}
	check := func(what string, view initialView, control initialView) {
		t.Helper()
		if !view.ok {
			t.Fatalf("%s: could not open the first flight to the alternate", what)
		}
		if len(view.token) != 0 {
			t.Errorf("%s: the alternate's first Initial carries a %d-byte address token", what, len(view.token))
		}
		for _, id := range view.identities {
			for _, primary := range control.identities {
				if bytes.Equal(id, primary) {
					t.Errorf("%s: the alternate's first ClientHello offers the primary's session ticket", what)
				}
			}
		}
		if len(view.identities) != 0 {
			t.Errorf("%s: the alternate's first ClientHello offers %d session tickets; want none", what, len(view.identities))
		}
	}

	session(e.cfg)
	e.p1.Record()
	session(e.cfg)
	control := openInitialView(e.p1.Sent())
	if !control.ok {
		t.Fatal("could not open the resumed first flight to the primary")
	}
	if len(control.identities) == 0 || len(control.token) == 0 {
		t.Fatalf("control: the resumed first flight to the primary offered %d tickets and a %d-byte token; the test "+
			"needs both to show they do not reach the alternate", len(control.identities), len(control.token))
	}

	direct := e.cfg
	direct.Endpoint, direct.AlternateEndpoints = e.a2.String(), nil
	e.p2.Record()
	c := failoverOpen(t, ctx, direct)
	assertPacketRoundTrip(t, ctx, c, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	c.Close()
	check("direct", openInitialView(e.p2.Sent()), control)

	// The failover: fresh caches filled at the primary again, so the alternate holds none of its own yet.
	e.cfg.SessionCaches = NewSessionCaches()
	session(e.cfg)
	e.p1.Record()
	e.p2.Record()
	client := failoverOpen(t, ctx, e.cfg)
	assertPacketRoundTrip(t, ctx, client, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	control = openInitialView(e.p1.Sent())
	e.drain()
	e.p1.Block()
	if _, ok := e.recover(ctx, client, time.Now(), 45*time.Second); !ok {
		t.Fatalf("no recovery within 45 s of the primary's block (in use %v)", e.inUse(client))
	}
	if got := e.inUse(client); got != e.a2 {
		t.Fatalf("recovered on %v, want the alternate %v", got, e.a2)
	}
	check("failover", openInitialView(e.p2.Sent()), control)
}

// TestEndpointCachesAreApart pins H2 for every cache, the TCP carrier's and the persona's included: what one address
// files, another address never reads, and each address reads its own.
func TestEndpointCachesAreApart(t *testing.T) {
	c := NewSessionCaches()
	a := c.forEndpoint(netip.MustParseAddrPort("192.0.2.1:443"))
	b := c.forEndpoint(netip.MustParseAddrPort("192.0.2.2:443"))
	const key = "relay.example"

	a.tokens.Put(key, &quic.ClientToken{})
	if b.tokens.Pop(key) != nil {
		t.Error("address B pops address A's QUIC token")
	}
	if a.tokens.Pop(key) == nil {
		t.Error("address A lost its own QUIC token")
	}
	if a.scope == b.scope || earlyKey(https3Options{authority: key, cacheScope: a.scope}, key) ==
		earlyKey(https3Options{authority: key, cacheScope: b.scope}, key) {
		t.Error("the 快速恢复连接 memory is shared between addresses")
	}
	// The session caches: a nil session is a valid Put, so use the cache's own Get on a marker key.
	for name, pair := range map[string][2]interface {
		put(string)
		has(string) bool
	}{
		"quic tls":    {tlsProbe{a.quicTLS}, tlsProbe{b.quicTLS}},
		"tcp utls":    {utlsProbe{a.utls}, utlsProbe{b.utls}},
		"persona tls": {utlsProbe{a.persona.utls}, utlsProbe{b.persona.utls}},
	} {
		pair[0].put(key)
		if pair[1].has(key) {
			t.Errorf("%s: address B reads address A's session", name)
		}
		if !pair[0].has(key) {
			t.Errorf("%s: address A lost its own session", name)
		}
	}
}

type tlsProbe struct{ c tls.ClientSessionCache }

func (p tlsProbe) put(key string) { p.c.Put(key, &tls.ClientSessionState{}) }
func (p tlsProbe) has(key string) bool {
	s, ok := p.c.Get(key)
	return ok && s != nil
}

type utlsProbe struct{ c utls.ClientSessionCache }

func (p utlsProbe) put(key string) { p.c.Put(key, &utls.ClientSessionState{}) }
func (p utlsProbe) has(key string) bool {
	s, ok := p.c.Get(key)
	return ok && s != nil
}
