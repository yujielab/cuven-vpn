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

// notifyingCache signals each ticket the client stores, and keeps the last one's length.
type notifyingCache struct {
	tls.ClientSessionCache
	put  chan struct{}
	size atomic.Int64
}

func (c *notifyingCache) Put(key string, cs *tls.ClientSessionState) {
	c.ClientSessionCache.Put(key, cs)
	if cs != nil {
		if ticket, _, err := cs.ResumptionState(); err == nil {
			c.size.Store(int64(len(ticket)))
		}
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
		marked := token.Swap(false) || tickets.resumes(hello)
		return quic.ServerHelloDecision{NoDatagrams: !marked, TLSConfig: tickets.config(marked)}, nil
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

	// dial reports whether the relay offered DATAGRAM, and fails unless the connection resumed exactly when resume.
	dial := func(cache *notifyingCache, resume bool) bool {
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
		if got := c.ConnectionState().TLS.DidResume; got != resume {
			t.Fatalf("resumed %v, want %v", got, resume)
		}
		return c.ConnectionState().SupportsDatagrams.Remote
	}
	newCache := func() *notifyingCache {
		return &notifyingCache{ClientSessionCache: tls.NewLRUClientSessionCache(4), put: make(chan struct{}, 1)}
	}

	marked := newCache()
	if !dial(marked, false) {
		t.Fatal("the token connection got no DATAGRAM")
	}
	if !dial(marked, true) {
		t.Fatal("a resumption of a stamped ticket got no DATAGRAM")
	}
	if !dial(marked, true) {
		t.Fatal("a resumption of a resumed connection's ticket got no DATAGRAM")
	}
	plain := newCache()
	if dial(plain, false) {
		t.Fatal("a fresh hello got DATAGRAM")
	}
	if dial(plain, true) {
		t.Fatal("a resumption of an unmarked ticket got DATAGRAM")
	}
	if m, p := marked.size.Load(), plain.size.Load(); m != p {
		t.Fatalf("stamped ticket %d B, unmarked %d B", m, p)
	}
}

func TestPSKIdentitiesMalformed(t *testing.T) {
	for _, hello := range [][]byte{nil, {1}, {1, 0, 0, 5, 3, 3}, {2, 0, 0, 0}} {
		if ids := pskIdentities(hello); ids != nil {
			t.Fatalf("pskIdentities(%x) = %x", hello, ids)
		}
	}
}

// tlab's fingerprint pass: the mark adds as little as can be to a ticket. A marked connection's ticket is the stock
// one (the same server offering DATAGRAM, no mark) plus the 1-byte stamp and crypto/tls's 3-byte length.
func TestDatagramMarkTicketOverhead(t *testing.T) {
	cert := newTestCertificate(t)
	size := func(stamp bool) int64 {
		t.Helper()
		server := cert.server.Clone()
		server.NextProtos = []string{"test"}
		listenTLS := server.Clone()
		conf := &quic.Config{EnableDatagrams: true}
		if stamp {
			tickets := &markTickets{}
			tickets.bind(listenTLS, server)
			conf.ServerHelloTap = func(_ *quic.ClientInfo, _ []byte) (quic.ServerHelloDecision, error) {
				return quic.ServerHelloDecision{TLSConfig: tickets.config(true)}, nil
			}
		}
		ln, err := quic.ListenAddr("127.0.0.1:0", listenTLS, conf)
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
		cache := &notifyingCache{ClientSessionCache: tls.NewLRUClientSessionCache(4), put: make(chan struct{}, 1)}
		client := cert.client("test")
		client.ClientSessionCache = cache
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := quic.DialAddr(ctx, ln.Addr().String(), client, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		select {
		case <-cache.put:
		case <-ctx.Done():
			t.Fatal("no session ticket")
		}
		return cache.size.Load()
	}
	stock, marked := size(false), size(true)
	if marked-stock != int64(len(datagramMarkStamp))+3 {
		t.Fatalf("marked ticket %d B, stock %d B: the mark costs %d B, want %d", marked, stock, marked-stock,
			len(datagramMarkStamp)+3)
	}
}
