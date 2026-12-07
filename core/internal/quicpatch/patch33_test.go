package quicpatch

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// pskIdentity returns the first pre_shared_key identity of a ClientHello handshake message, or nil.
func pskIdentity(hello []byte) []byte {
	if len(hello) < 4+2+32+1 {
		return nil
	}
	p := hello[4+2+32:]
	skip := func(n int) bool {
		if len(p) < n {
			return false
		}
		p = p[n:]
		return true
	}
	if !skip(1+int(p[0])) || len(p) < 2 || !skip(2+int(binary.BigEndian.Uint16(p))) || len(p) < 1 ||
		!skip(1+int(p[0])) || len(p) < 2 {
		return nil
	}
	exts := p[2 : 2+int(binary.BigEndian.Uint16(p))]
	for len(exts) >= 4 {
		typ, n := binary.BigEndian.Uint16(exts), int(binary.BigEndian.Uint16(exts[2:]))
		body := exts[4 : 4+n]
		exts = exts[4+n:]
		if typ != 41 || len(body) < 4 { // pre_shared_key
			continue
		}
		ids := body[2 : 2+int(binary.BigEndian.Uint16(body))]
		return ids[2 : 2+int(binary.BigEndian.Uint16(ids))]
	}
	return nil
}

// TestTicketExtraStampsTickets checks patch 33: the tap's TicketExtra is appended to the connection's session ticket,
// stamped and unstamped tickets have the same length, and on resumption the tap reads the stamp back from the PSK
// identity with tls.Config.DecryptTicket (r17-policer's (c), PROBE-1).
func TestTicketExtraStampsTickets(t *testing.T) {
	stls := serverTLS(t)
	stamp := bytes.Repeat([]byte{0xa5}, 16)
	filler := bytes.Repeat([]byte{0x00}, 16)
	var mu sync.Mutex
	seen := map[string][]byte{} // server name of a resumed hello → the stamp found in its ticket
	tap := func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		name := "plain.test"
		if bytes.Contains(hello, []byte("marked.test")) {
			name = "marked.test"
		}
		if id := pskIdentity(hello); id != nil {
			if ss, err := stls.DecryptTicket(id, tls.ConnectionState{}); err == nil && ss != nil {
				for _, e := range ss.Extra {
					if len(e) == 16 {
						mu.Lock()
						seen[name] = bytes.Clone(e)
						mu.Unlock()
					}
				}
			}
		}
		extra := filler
		if name == "marked.test" {
			extra = stamp
		}
		return quic.ServerHelloDecision{TicketExtra: extra}, nil
	}
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", stls, &quic.Config{Allow0RTT: true, ServerHelloTap: tap})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				if str, err := c.AcceptStream(context.Background()); err == nil {
					buf := make([]byte, 5)
					n, _ := str.Read(buf)
					_, _ = str.Write(buf[:n])
					_ = str.Close()
				}
				<-c.Context().Done()
			}()
		}
	}()
	ticketLen := map[string]int{}
	for _, name := range []string{"marked.test", "plain.test"} {
		cache := tls.NewLRUClientSessionCache(2)
		dial := func() *quic.Conn {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conf := clientTLS()
			conf.ServerName = name
			conf.ClientSessionCache = cache
			c, err := quic.DialAddrEarly(ctx, ln.Addr().String(), conf, &quic.Config{})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return c
		}
		c := dial()
		str, err := c.OpenStreamSync(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = str.Write([]byte("hello"))
		_ = str.Close()
		buf := make([]byte, 5)
		_, _ = str.Read(buf)
		time.Sleep(100 * time.Millisecond)
		c.CloseWithError(0, "")
		cs, ok := cache.Get(name)
		if !ok {
			t.Fatalf("%s: no ticket", name)
		}
		ticket, _, err := cs.ResumptionState()
		if err != nil {
			t.Fatal(err)
		}
		ticketLen[name] = len(ticket)
		c = dial()
		<-c.HandshakeComplete()
		if !c.ConnectionState().TLS.DidResume {
			t.Fatalf("%s: did not resume", name)
		}
		c.CloseWithError(0, "")
	}
	if ticketLen["marked.test"] != ticketLen["plain.test"] {
		t.Errorf("ticket lengths differ: marked %d, plain %d", ticketLen["marked.test"], ticketLen["plain.test"])
	}
	mu.Lock()
	defer mu.Unlock()
	if !bytes.Equal(seen["marked.test"], stamp) || !bytes.Equal(seen["plain.test"], filler) {
		t.Fatalf("stamps read back from resumed hellos: %x", seen)
	}
}
