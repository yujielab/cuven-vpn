package cuventransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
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

// tlab's fingerprint pass (n=50 per arm, AUC 1.0 on a 1-2 B gap): every relay ticket is exactly the size of a stock
// quic-go server's (default Config, DATAGRAM, the same 0-RTT setting) for the same session, over the whole grid of
// DatagramMark, Rome and REL-1b's early data. The real relay (ServeHTTPS3Relay) serves fresh and resumed sessions; a
// marked session, which needs a Mirage token, is served by the relay's own tap and transport parameters.
func TestDatagramMarkTicketStockSize(t *testing.T) {
	cert := newTestCertificate(t)
	users := t.TempDir() + "/users"
	if err := os.WriteFile(users, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func(tlsConf *tls.Config, conf *quic.Config) string {
		t.Helper()
		ln, err := quic.ListenAddrEarly("127.0.0.1:0", tlsConf, conf)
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
				go func() { <-c.Context().Done() }()
			}
		}()
		return ln.Addr().String()
	}
	// ticket dials addr and returns the ticket's size and whether DATAGRAM was offered.
	ticket := func(addr string, cache *notifyingCache) (int64, bool) {
		t.Helper()
		client := cert.client(http3.NextProtoH3)
		client.ClientSessionCache = cache
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := quic.DialAddr(ctx, addr, client, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		select {
		case <-cache.put:
		case <-ctx.Done():
			t.Fatal("no session ticket")
		}
		return cache.size.Load(), c.ConnectionState().SupportsDatagrams.Remote
	}
	newCache := func() *notifyingCache {
		return &notifyingCache{ClientSessionCache: tls.NewLRUClientSessionCache(4), put: make(chan struct{}, 1)}
	}
	for _, early := range []bool{false, true} {
		stockTLS := cert.server.Clone()
		stockTLS.NextProtos = []string{http3.NextProtoH3}
		stock, _ := ticket(serve(stockTLS, &quic.Config{EnableDatagrams: true, Allow0RTT: early}), newCache())
		for _, rome := range []bool{false, true} {
			opts := HTTPS3Options{EarlyData: early, DatagramMark: true}
			if rome {
				rs, err := NewRomeServer(RomeOptions{UsersFile: users, EarlyData: early})
				if err != nil {
					t.Fatal(err)
				}
				opts.Rome = rs
			}
			server := cert.server.Clone()
			server.NextProtos = []string{http3.NextProtoH3}
			if early {
				if err := newEarlyData().configure(server); err != nil {
					t.Fatal(err)
				}
			}
			listenTLS := server.Clone()
			tickets := &markTickets{}
			tickets.bind(listenTLS, server)
			var token atomic.Bool
			token.Store(true)
			conf := https3QUICConfig(RelayConfig{}, opts) // the relay's transport parameters
			conf.Allow0RTT = early
			conf.ServerHelloTap = datagramMarkTap(func([]byte) bool { return token.Swap(false) }, tickets)
			addr := serve(listenTLS, conf)
			marked, plain := newCache(), newCache()
			relayTicketsMatch(t, cert, early, rome, stock, ticket, newCache)
			for _, c := range []struct {
				name     string
				cache    *notifyingCache
				datagram bool
			}{{"marked", marked, true}, {"resumed marked", marked, true}, {"unmarked", plain, false}, {"resumed unmarked", plain, false}} {
				size, datagram := ticket(addr, c.cache)
				if datagram != c.datagram {
					t.Fatalf("early %v, Rome %v, %s: DATAGRAM %v", early, rome, c.name, datagram)
				}
				if size != stock {
					t.Errorf("early %v, Rome %v, %s: ticket %d B, stock quic-go's %d B", early, rome, c.name, size, stock)
				}
			}
		}
	}
}

// relayTicketsMatch checks the real relay's fresh and resumed tickets against stock, DatagramMark off and on.
func relayTicketsMatch(t *testing.T, cert testCertificate, early, rome bool, stock int64,
	ticket func(string, *notifyingCache) (int64, bool), newCache func() *notifyingCache) {
	t.Helper()
	users := t.TempDir() + "/users"
	if err := os.WriteFile(users, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	for _, mark := range []bool{false, true} {
		opts := HTTPS3Options{EarlyData: early, DatagramMark: mark}
		if rome {
			rs, err := NewRomeServer(RomeOptions{UsersFile: users, EarlyData: early})
			if err != nil {
				t.Fatal(err)
			}
			opts.Rome = rs
		}
		listener := localSocket(t)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- ServeHTTPS3Relay(ctx, listener, cert.server, RelayConfig{Key: key, Upstream: socketAddr(localSocket(t))}, opts)
		}()
		addr := listener.LocalAddr().String()
		cache := newCache()
		for _, name := range []string{"fresh", "resumed"} {
			size, datagram := ticket(addr, cache)
			if datagram == mark {
				t.Errorf("relay early %v, Rome %v, mark %v, %s: DATAGRAM %v", early, rome, mark, name, datagram)
			}
			if size != stock {
				t.Errorf("relay early %v, Rome %v, mark %v, %s: ticket %d B, stock quic-go's %d B", early, rome, mark,
					name, size, stock)
			}
		}
		cancel()
		<-done
	}
}

// padTicketParams leaves every value readable: an unmarked relay ticket's quic-go entry (the relay's limits, no
// max_datagram_frame_size), padded to stock's length, parses to the same parameters.
func TestPadTicketParams(t *testing.T) {
	entry := []byte(quicTicketPrefix + "\x00\x00\x00\x01")
	entry = quicvarint.Append(entry, 6)
	entry = quicvarint.Append(entry, 1)
	header := len(entry)
	for _, p := range [][2]uint64{
		{0x04, 128 << 10}, {0x05, 64 << 10}, {0x06, 64 << 10}, {0x07, 64 << 10}, {0x08, 16}, {0x09, 8}, {0x0e, 4},
	} {
		entry = quicvarint.Append(entry, p[0])
		entry = quicvarint.Append(entry, uint64(quicvarint.Len(p[1])))
		entry = quicvarint.Append(entry, p[1])
	}
	entry = append(entry, 0x1d, 0) // reset_stream_at, empty
	_, want, ok := parseTicketEntry(entry)
	if !ok {
		t.Fatal("entry did not parse")
	}
	padded := padTicketParams(entry)
	if len(padded)-header != stockTicketParamsLen {
		t.Fatalf("padded parameters %d B, want %d", len(padded)-header, stockTicketParamsLen)
	}
	_, got, ok := parseTicketEntry(padded)
	if !ok || len(got) != len(want) {
		t.Fatalf("padded entry: ok %v, %d parameters, want %d", ok, len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].id, want[i].id) || got[i].value != want[i].value || !bytes.Equal(got[i].raw, want[i].raw) {
			t.Fatalf("parameter %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	if ticketOffersDatagrams([][]byte{padded}) {
		t.Fatal("no max_datagram_frame_size, yet it offers DATAGRAM")
	}
	if !ticketOffersDatagrams([][]byte{append(bytes.Clone(entry), 0x20, 2, 0x7f, 0xff)}) {
		t.Fatal("max_datagram_frame_size, yet it does not offer DATAGRAM")
	}
	if !bytes.Equal(padTicketParams([]byte("other")), []byte("other")) {
		t.Fatal("an entry not quic-go's changed")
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
