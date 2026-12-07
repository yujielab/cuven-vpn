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
	// The relay's own tap (datagramMarkTap), with the token check standing in for mirageRouter.check.
	conf.ServerHelloTap = datagramMarkTap(func([]byte) bool { return token.Swap(false) }, tickets)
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
			conf.ServerHelloTap = datagramMarkTap(func([]byte) bool { return true }, tickets)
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

// pinnedCache always offers one session: a forged one, here.
type pinnedCache struct{ cs *tls.ClientSessionState }

func (p pinnedCache) Get(string) (*tls.ClientSessionState, bool) { return p.cs, true }
func (pinnedCache) Put(string, *tls.ClientSessionState)          {}

// Fix-check 2, item 1 (hs's end-to-end ask): a captured stamped identity sent with a binder the sender cannot make
// (its own session's secret) is the identity crypto/tls picks, so DatagramsOnResume says yes, but the binder check
// then aborts the handshake: the sender never completes it and never sees the DATAGRAM offer.
func TestDatagramMarkStampedIdentityBadBinder(t *testing.T) {
	cert := newTestCertificate(t)
	server := cert.server.Clone()
	server.NextProtos = []string{"test"}
	listenTLS := server.Clone()
	tickets := &markTickets{}
	tickets.bind(listenTLS, server)
	var token atomic.Bool
	token.Store(true)
	var stampedResumes atomic.Int32
	real := datagramMarkTap(func([]byte) bool { return token.Swap(false) }, tickets)
	conf := &quic.Config{EnableDatagrams: true}
	conf.ServerHelloTap = func(info *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		d, err := real(info, hello)
		if onResume := d.DatagramsOnResume; onResume != nil {
			d.DatagramsOnResume = func(extra [][]byte) bool {
				ok := onResume(extra)
				if ok {
					stampedResumes.Add(1)
				}
				return ok
			}
		}
		return d, err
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
	ticketOf := func() *tls.ClientSessionState {
		t.Helper()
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
		cs, _ := cache.Get(client.ServerName)
		return cs
	}
	marked := ticketOf()   // the token connection: a stamped ticket (the captured identity)
	attacker := ticketOf() // an unmarked connection: the prober's own session and secret
	stampedIdentity, _, err := marked.ResumptionState()
	if err != nil {
		t.Fatal(err)
	}
	_, ownState, err := attacker.ResumptionState()
	if err != nil {
		t.Fatal(err)
	}
	forged, err := tls.NewResumptionState(stampedIdentity, ownState)
	if err != nil {
		t.Fatal(err)
	}
	client := cert.client("test")
	client.ClientSessionCache = pinnedCache{forged}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, ln.Addr().String(), client, &quic.Config{EnableDatagrams: true})
	if err == nil {
		defer c.CloseWithError(0, "")
		t.Fatalf("a stamped identity with a bad binder completed the handshake (DATAGRAM %v)",
			c.ConnectionState().SupportsDatagrams.Remote)
	}
	if stampedResumes.Load() != 1 {
		t.Fatalf("DatagramsOnResume said yes %d times; the forged hello did not reach it", stampedResumes.Load())
	}
}
