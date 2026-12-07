package cuventransport

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// notifyingCache signals each ticket the client stores.
type notifyingCache struct {
	tls.ClientSessionCache
	put chan struct{}
}

func (c *notifyingCache) Put(key string, cs *tls.ClientSessionState) {
	c.ClientSessionCache.Put(key, cs)
	if cs != nil {
		select {
		case c.put <- struct{}{}:
		default:
		}
	}
}

// DESIGN19 option (c): a ticket the relay issues on a marked connection is stamped, and a stock 0-RTT resumption
// with it gets DATAGRAM without a token; a ticket from an unmarked connection, and a fresh hello, get none.
func TestDatagramMarkTicketResumes(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "early"}[early], func(t *testing.T) {
			testDatagramMarkTicketResumes(t, early)
		})
	}
}

func testDatagramMarkTicketResumes(t *testing.T, early bool) {
	cert := newTestCertificate(t)
	server := cert.server.Clone()
	server.NextProtos = []string{"test"}
	if early {
		if err := newEarlyData().configure(server); err != nil {
			t.Fatal(err)
		}
	}
	listenTLS := server.Clone()
	tickets := &markTickets{}
	tickets.bind(listenTLS, server)

	// The first connection stands for a valid token; after it only a stamped PSK marks.
	var token atomic.Bool
	token.Store(true)
	conf := &quic.Config{EnableDatagrams: true, Allow0RTT: true}
	conf.ServerHelloTap = func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		if !token.Swap(false) && !tickets.resumes(hello) {
			return quic.ServerHelloDecision{NoDatagrams: true}, nil
		}
		return quic.ServerHelloDecision{TLSConfig: tickets.config()}, nil
	}
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", listenTLS, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	addr := ln.Addr().(*net.UDPAddr)

	dial := func(cache *notifyingCache) bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		client := cert.client("test")
		client.ClientSessionCache = cache
		c, err := quic.DialAddr(ctx, addr.String(), client, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		select {
		case <-cache.put:
		case <-ctx.Done():
			t.Fatal("no session ticket")
		}
		return c.ConnectionState().SupportsDatagrams.Remote
	}
	newCache := func() *notifyingCache {
		return &notifyingCache{tls.NewLRUClientSessionCache(4), make(chan struct{}, 1)}
	}

	marked := newCache()
	if !dial(marked) {
		t.Fatal("the token connection got no DATAGRAM")
	}
	if !dial(marked) {
		t.Fatal("a resumption of a stamped ticket got no DATAGRAM")
	}
	if !dial(marked) {
		t.Fatal("a resumption of a resumed connection's ticket got no DATAGRAM")
	}
	plain := newCache()
	if dial(plain) {
		t.Fatal("a fresh hello got DATAGRAM")
	}
	if dial(plain) {
		t.Fatal("a resumption of an unmarked ticket got DATAGRAM")
	}
}

func TestPSKIdentitiesMalformed(t *testing.T) {
	for _, hello := range [][]byte{nil, {1}, {1, 0, 0, 5, 3, 3}, {2, 0, 0, 0}} {
		if ids := pskIdentities(hello); ids != nil {
			t.Fatalf("pskIdentities(%x) = %x", hello, ids)
		}
	}
}
