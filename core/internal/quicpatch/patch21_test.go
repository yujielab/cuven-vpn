package quicpatch

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Patch 21: early Extended CONNECT on a 0-RTT connection, from the server's remembered SETTINGS.

type connKey struct{}

// earlyRequest is what the server saw of an Extended CONNECT request.
type earlyRequest struct {
	early    bool // the server's handshake was not complete yet
	used0RTT bool
}

// h3EarlyServer serves Extended CONNECT with 200 on an early listener. The n-th accepted connection (from 1) is
// served by servers[min(n, len)-1], so a test can change the SETTINGS between connections. Each listener of a test
// shares tlsConf, and so its session ticket keys.
func h3EarlyServer(t *testing.T, tlsConf *tls.Config, allow0RTT bool, servers ...*http3.Server) (net.Addr, <-chan earlyRequest) {
	t.Helper()
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", tlsConf, &quic.Config{Allow0RTT: allow0RTT, EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	requests := make(chan earlyRequest, 16)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn := r.Context().Value(connKey{}).(*quic.Conn)
		seen := earlyRequest{early: true}
		select {
		case <-conn.HandshakeComplete():
			seen.early = false
		default:
		}
		seen.used0RTT = conn.ConnectionState().Used0RTT
		requests <- seen
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	for _, s := range servers {
		s.Handler = handler
		s.ConnContext = func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		}
	}
	go func() {
		for n := 0; ; n++ {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go servers[min(n, len(servers)-1)].ServeQUICConn(conn)
		}
	}()
	return ln.Addr(), requests
}

func h3ServerTLS(t *testing.T) *tls.Config {
	c := serverTLS(t)
	c.NextProtos = []string{http3.NextProtoH3}
	return c
}

func h3ClientTLS(cache tls.ClientSessionCache) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, ServerName: "relay.test", NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13, ClientSessionCache: cache,
	}
}

func connectUDP() *http.Request {
	return &http.Request{
		Method: http.MethodConnect, Proto: "connect-udp",
		URL:    &url.URL{Scheme: "https", Host: "relay.test:443", Path: "/.well-known/masque/udp/192.0.2.1/443/"},
		Header: http.Header{http3.CapsuleProtocolHeader: []string{"?1"}},
	}
}

// h3Dial dials server over a socket that delays the client's datagrams by delay, so the handshake lasts at least
// that long, and returns the HTTP/3 client connection.
func h3Dial(t *testing.T, server net.Addr, cache tls.ClientSessionCache, delay time.Duration, remembered *http3.Settings) (*quic.Conn, *http3.ClientConn) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: &delayConn{PacketConn: udp, delay: delay}}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.DialEarly(ctx, server, h3ClientTLS(cache), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	h3 := (&http3.Transport{EnableDatagrams: true, RememberedSettings: remembered}).NewClientConn(conn)
	return conn, h3
}

// primeTicket runs one connection to server so the cache holds a ticket that allows 0-RTT, and returns the
// server's SETTINGS.
func primeTicket(t *testing.T, server net.Addr, cache tls.ClientSessionCache, requests <-chan earlyRequest) *http3.Settings {
	t.Helper()
	conn, h3 := h3Dial(t, server, cache, 0, nil)
	select {
	case <-h3.ReceivedSettings():
	case <-time.After(5 * time.Second):
		t.Fatal("no SETTINGS")
	}
	str, err := h3.OpenRequestStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := str.SendRequestHeader(connectUDP()); err != nil {
		t.Fatal(err)
	}
	if rsp, err := str.ReadResponse(); err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("response %v, %v", rsp, err)
	}
	<-requests
	deadline := time.Now().Add(5 * time.Second)
	for {
		if s, ok := cache.Get("relay.test"); ok && s != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no session ticket")
		}
		time.Sleep(5 * time.Millisecond)
	}
	settings := h3.Settings()
	conn.CloseWithError(0, "")
	return settings
}

func newCache() tls.ClientSessionCache { return tls.NewLRUClientSessionCache(4) }

// sendEarly opens a request stream and sends the Extended CONNECT, reporting how long SendRequestHeader blocked and
// whether the handshake was complete when it returned.
func sendEarly(t *testing.T, conn *quic.Conn, h3 *http3.ClientConn) (*http3.RequestStream, time.Duration, bool, error) {
	t.Helper()
	str, err := h3.OpenRequestStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = str.SendRequestHeader(connectUDP())
	took := time.Since(start)
	complete := false
	select {
	case <-conn.HandshakeComplete():
		complete = true
	default:
	}
	return str, took, complete, err
}

const earlyDelay = 150 * time.Millisecond

// TestEarlyExtendedConnect: with the remembered SETTINGS the request goes out as 0-RTT data, before the handshake
// completes, and the server receives it before its handshake completes; without them it waits for the SETTINGS
// (upstream), which the server sends only after a round trip.
func TestEarlyExtendedConnect(t *testing.T) {
	tlsConf := h3ServerTLS(t)
	server, requests := h3EarlyServer(t, tlsConf, true, &http3.Server{EnableDatagrams: true})
	for _, remember := range []bool{true, false} {
		cache := newCache()
		settings := primeTicket(t, server, cache, requests)
		if !settings.EnableExtendedConnect || !settings.EnableDatagrams {
			t.Fatalf("settings %+v", settings)
		}
		var remembered *http3.Settings
		if remember {
			remembered = settings
		}
		conn, h3 := h3Dial(t, server, cache, earlyDelay, remembered)
		if !conn.ConnectionState().Offered0RTT {
			t.Fatal("no 0-RTT keys from a resumed ticket")
		}
		str, took, complete, err := sendEarly(t, conn, h3)
		if err != nil {
			t.Fatal(err)
		}
		if remember && (complete || took > earlyDelay/2) {
			t.Fatalf("remembered SETTINGS: the request waited %v (handshake complete %v)", took, complete)
		}
		if !remember && (!complete || took < earlyDelay) {
			t.Fatalf("no remembered SETTINGS: the request went out after %v (handshake complete %v)", took, complete)
		}
		rsp, err := str.ReadResponse()
		if err != nil || rsp.StatusCode != http.StatusOK {
			t.Fatalf("response %v, %v", rsp, err)
		}
		seen := <-requests
		if !seen.used0RTT || seen.early != remember {
			t.Fatalf("remember=%v: the server saw %+v", remember, seen)
		}
		if !conn.ConnectionState().Used0RTT {
			t.Fatal("0-RTT was not accepted")
		}
		conn.CloseWithError(0, "")
	}
}

// TestEarlyExtendedConnectNeeds0RTT: remembered SETTINGS are never used without 0-RTT keys: with no ticket, the
// request waits for the server's SETTINGS as upstream.
func TestEarlyExtendedConnectNeeds0RTT(t *testing.T) {
	server, requests := h3EarlyServer(t, h3ServerTLS(t), true, &http3.Server{EnableDatagrams: true})
	remembered := &http3.Settings{EnableDatagrams: true, EnableExtendedConnect: true}
	conn, h3 := h3Dial(t, server, newCache(), earlyDelay, remembered)
	if conn.ConnectionState().Offered0RTT {
		t.Fatal("0-RTT keys without a ticket")
	}
	str, took, complete, err := sendEarly(t, conn, h3)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-h3.ReceivedSettings():
	default:
		t.Fatalf("the request went out after %v before the SETTINGS (handshake complete %v)", took, complete)
	}
	if _, err := str.ReadResponse(); err != nil {
		t.Fatal(err)
	}
	if seen := <-requests; seen.early || seen.used0RTT {
		t.Fatalf("the server saw %+v", seen)
	}
}

// TestEarlySettingsReduced: a server that accepted 0-RTT and then disables HTTP datagrams it enabled before gets
// H3_SETTINGS_ERROR (RFC 9114, Section 7.2.4.2).
func TestEarlySettingsReduced(t *testing.T) {
	server, requests := h3EarlyServer(t, h3ServerTLS(t), true,
		&http3.Server{EnableDatagrams: true}, &http3.Server{EnableDatagrams: false})
	cache := newCache()
	settings := primeTicket(t, server, cache, requests)
	conn, h3 := h3Dial(t, server, cache, earlyDelay, settings)
	if _, _, _, err := sendEarly(t, conn, h3); err != nil {
		t.Fatal(err)
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stayed open on reduced SETTINGS")
	}
	var appErr *quic.ApplicationError
	if err := context.Cause(conn.Context()); !errors.As(err, &appErr) || appErr.Remote ||
		appErr.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeSettingsError) {
		t.Fatalf("closed with %v", err)
	}
	select {
	case <-h3.ReceivedSettings():
		t.Fatal("reduced SETTINGS were delivered")
	default:
	}
}

// TestEarlyExtendedConnectRejected: when the server rejects 0-RTT, the early request fails with Err0RTTRejected and
// the connection continues as 1-RTT (NextConnection), where a new client connection waits for the SETTINGS. The
// second listener shares the first one's ticket keys but refuses 0-RTT.
func TestEarlyExtendedConnectRejected(t *testing.T) {
	tlsConf := h3ServerTLS(t)
	first, requests := h3EarlyServer(t, tlsConf, true, &http3.Server{EnableDatagrams: true})
	refusing, refusedRequests := h3EarlyServer(t, tlsConf, false, &http3.Server{EnableDatagrams: true})
	cache := newCache()
	settings := primeTicket(t, first, cache, requests)
	conn, h3 := h3Dial(t, refusing, cache, earlyDelay, settings)
	if !conn.ConnectionState().Offered0RTT {
		t.Fatal("no 0-RTT keys from a resumed ticket")
	}
	str, _, _, err := sendEarly(t, conn, h3)
	if err == nil {
		_, err = str.ReadResponse()
	}
	if !errors.Is(err, quic.Err0RTTRejected) {
		t.Fatalf("the early request ended with %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	next, err := conn.NextConnection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st := next.ConnectionState(); st.Used0RTT || st.Offered0RTT {
		t.Fatalf("after a rejection: Used0RTT %v, Offered0RTT %v (a rejection clears Offered0RTT)", st.Used0RTT, st.Offered0RTT)
	}
	h3next := (&http3.Transport{EnableDatagrams: true, RememberedSettings: settings}).NewClientConn(next)
	str, took, complete, err := sendEarly(t, next, h3next)
	if err != nil || !complete {
		t.Fatalf("1-RTT request: %v (complete %v after %v)", err, complete, took)
	}
	select {
	case <-h3next.ReceivedSettings():
	default:
		t.Fatal("the 1-RTT request went out before the SETTINGS")
	}
	if rsp, err := str.ReadResponse(); err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("response %v, %v", rsp, err)
	}
	if seen := <-refusedRequests; seen.early || seen.used0RTT {
		t.Fatalf("the server saw %+v", seen)
	}
}

// TestEarlySettingsReducedExtendedConnect: a server that accepted 0-RTT and then leaves Extended CONNECT out of its
// SETTINGS gets H3_SETTINGS_ERROR. The http3 server always enables it, so this server writes its control stream
// itself; it shares the first listener's ticket keys.
func TestEarlySettingsReducedExtendedConnect(t *testing.T) {
	tlsConf := h3ServerTLS(t)
	first, requests := h3EarlyServer(t, tlsConf, true, &http3.Server{EnableDatagrams: true})
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", tlsConf, &quic.Config{Allow0RTT: true, EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		str, err := conn.OpenUniStream()
		if err != nil {
			return
		}
		// Control stream (type 0), SETTINGS (type 4) with only H3_DATAGRAM (0x33) = 1.
		_, _ = str.Write([]byte{0x00, 0x04, 0x03, 0x40, 0x33, 0x01})
		<-conn.Context().Done()
	}()
	cache := newCache()
	settings := primeTicket(t, first, cache, requests)
	conn, h3 := h3Dial(t, ln.Addr(), cache, earlyDelay, settings)
	if _, _, _, err := sendEarly(t, conn, h3); err != nil {
		t.Fatal(err)
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stayed open without Extended CONNECT")
	}
	var appErr *quic.ApplicationError
	if err := context.Cause(conn.Context()); !errors.As(err, &appErr) || appErr.Remote ||
		appErr.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeSettingsError) {
		t.Fatalf("closed with %v", err)
	}
}

// TestRememberedSettingsWithout0RTT: on a connection without 0-RTT the remembered SETTINGS are never used, so a
// server that now disables HTTP datagrams is legitimate (RFC 9114, Section 7.2.4.2 binds only 0-RTT): the connection
// stays open and Settings reports the server's values.
func TestRememberedSettingsWithout0RTT(t *testing.T) {
	server, _ := h3EarlyServer(t, h3ServerTLS(t), true, &http3.Server{EnableDatagrams: false})
	remembered := &http3.Settings{EnableDatagrams: true, EnableExtendedConnect: true}
	conn, h3 := h3Dial(t, server, newCache(), 0, remembered)
	if conn.ConnectionState().Offered0RTT {
		t.Fatal("0-RTT keys without a ticket")
	}
	select {
	case <-h3.ReceivedSettings():
	case <-conn.Context().Done():
		t.Fatalf("closed: %v", context.Cause(conn.Context()))
	case <-time.After(5 * time.Second):
		t.Fatal("no SETTINGS")
	}
	if s := h3.Settings(); s.EnableDatagrams || !s.EnableExtendedConnect {
		t.Fatalf("settings %+v", s)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-conn.Context().Done():
		t.Fatalf("closed: %v", context.Cause(conn.Context()))
	default:
	}
}
