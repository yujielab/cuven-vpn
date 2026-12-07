package hy2

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// sessionServer authenticates Hysteria clients over HTTP/3 and echoes their
// UDP messages. Every connection it accepted can be closed from the test.
type sessionServer struct {
	addr   string
	roots  *x509.CertPool
	socket *net.UDPConn
	mu     sync.Mutex
	conns  []*quic.Conn
}

func startSessionServer(t *testing.T) *sessionServer {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	transport := &quic.Transport{Conn: socket}
	listener, err := transport.Listen(&tls.Config{
		Certificates: []tls.Certificate{certificate}, NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	server := &sessionServer{addr: socket.LocalAddr().String(), roots: roots, socket: socket}
	h3 := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Hysteria-UDP", "true")
		w.WriteHeader(233)
	})}
	var served sync.WaitGroup
	served.Go(func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			server.mu.Lock()
			server.conns = append(server.conns, conn)
			server.mu.Unlock()
			served.Go(func() {
				for {
					datagram, err := conn.ReceiveDatagram(conn.Context())
					if err != nil {
						return
					}
					if message, err := decodeUDP(datagram); err == nil {
						_ = conn.SendDatagram(message.encode(nil))
					}
				}
			})
			served.Go(func() { _ = h3.ServeQUICConn(conn) })
		}
	})
	t.Cleanup(func() {
		_ = h3.Close()
		_ = listener.Close()
		_ = transport.Close()
		_ = socket.Close()
		served.Wait()
	})
	return server
}

func (s *sessionServer) closeConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.conns {
		_ = conn.CloseWithError(noError, "")
	}
}

func (s *sessionServer) config() Config {
	return Config{Address: s.addr, Auth: "secret", RootCAs: s.roots, ServerName: "127.0.0.1"}
}

func echoUDP(t *testing.T, session *UDPSession, round byte) {
	t.Helper()
	want := []byte{'s', 'w', round}
	for attempt := 0; attempt < 20; attempt++ {
		if err := session.Send(want, "192.0.2.1:443"); err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		got, _, err := session.Receive(wait)
		cancel()
		if err == nil && bytes.Equal(got, want) {
			return
		}
		if errors.Is(err, net.ErrClosed) {
			t.Fatal("UDP session closed")
		}
	}
	t.Fatalf("datagram %d was not echoed", round)
}

func TestSessionSwapKeepsConnection(t *testing.T) {
	server := startSessionServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	session, err := DialSession(ctx, server.config())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if session.Carrier() != "hy2" || !session.UDPEnabled() {
		t.Fatalf("carrier %q, UDP %v", session.Carrier(), session.UDPEnabled())
	}
	udp, err := session.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	echoUDP(t, udp, 1)
	first := session.client.Load()
	if !session.NetworkChanged(netpath.Hint{Available: true, Name: "en1", Type: netpath.InterfaceWiFi}) {
		t.Fatal("NetworkChanged returned false")
	}
	deadline := time.Now().Add(3 * time.Second)
	for session.Counters().PathMigrations != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// The same connection and UDP session continue on the new socket.
	for round := byte(2); round < 6; round++ {
		echoUDP(t, udp, round)
	}
	counters := session.Counters()
	if counters.PathMigrations != 1 || counters.CarrierReconnects != 0 || session.client.Load() != first {
		t.Fatalf("counters %+v after a swap", counters)
	}
	if counters.PaddingBytesSent != -1 || counters.PaddingBytesReceived != -1 || counters.CarrierFallbacks != -1 ||
		counters.CoverBytesReceived != 0 {
		t.Fatalf("uncounted fields %+v", counters)
	}
	if session.NetworkChanged(netpath.Hint{Available: true, Name: "pdp_ip0", Flags: netpath.FlagIPv6}) {
		t.Fatal("an IPv6-only path accepted an IPv4 server")
	}
	if session.RelayCoverLevel() != 0 {
		t.Fatal("HY2 reported relay cover")
	}
}

func TestSessionReconnectsAfterServerClose(t *testing.T) {
	server := startSessionServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	session, err := DialSession(ctx, server.config())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	udp, err := session.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	echoUDP(t, udp, 1)
	before := session.PacketsReceived()
	sent, received, _, _, ok := session.WireStats()
	if !ok || sent == 0 || received == 0 || session.KeyExchange() == 0 {
		t.Fatal("no wire stats")
	}
	server.closeConnections()
	deadline := time.Now().Add(5 * time.Second)
	for session.Counters().CarrierReconnects != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := session.Counters().CarrierReconnects; n != 1 {
		t.Fatalf("%d reconnects, want 1", n)
	}
	select {
	case <-session.Done():
		t.Fatal("session ended after a reconnect")
	default:
	}
	// The old UDP session ended with its connection; a new one works.
	if _, _, err := udp.Receive(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old UDP session returned %v", err)
	}
	udp, err = session.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	echoUDP(t, udp, 2)
	if after := session.PacketsReceived(); after <= before {
		t.Fatalf("packets received went from %d to %d", before, after)
	}
	if again, _, _, _, _ := session.WireStats(); again < sent {
		t.Fatal("wire bytes decreased across the reconnect")
	}
}

func TestSessionOutageEnds(t *testing.T) {
	server := startSessionServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	config := server.config()
	config.MaxIdleTimeout = time.Second
	session, err := dialSession(ctx, config, sessionTiming{outage: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	_ = server.socket.Close()
	start := time.Now()
	select {
	case <-session.Done():
		t.Logf("session ended %v after the server vanished", time.Since(start).Round(time.Millisecond))
	case <-time.After(10 * time.Second):
		t.Fatal("session did not end")
	}
	if _, err := session.OpenTCP(ctx, "192.0.2.1:80"); err == nil {
		t.Fatal("an ended session opened a stream")
	}
	if session.NetworkChanged(netpath.Hint{Available: true}) {
		t.Fatal("an ended session handled a network change")
	}
	if session.Carrier() != "" {
		t.Fatalf("carrier %q after the end", session.Carrier())
	}
}

// TestSessionReconnectStormBacksOff (R4's hostile-relay audit): with every connection closed as soon as it is
// installed, the session reconnected at full handshake speed; the backoff now carries across reconnects while
// connections die young, and the outage budget runs out.
func TestSessionReconnectStormBacksOff(t *testing.T) {
	server := startSessionServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	session, err := DialSession(ctx, server.config())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	stop := make(chan struct{})
	go func() {
		var last *Client
		for {
			select {
			case <-stop:
				return
			default:
			}
			if c := session.client.Load(); c != nil && c != last {
				last = c
				_ = c.Close()
			}
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(3 * time.Second)
	close(stop)
	n := session.reconnects.Load()
	t.Logf("%d reconnects in 3 s of a storm", n)
	if n > 10 || n < 2 {
		t.Fatalf("%d reconnects in 3 s of a storm, want 2..10", n)
	}
}

// TestSessionFlakyLinkSurvives (R4's second review): every connection dies 3 s after it is installed while carrying
// the user's traffic, as on a bad cellular link; the session must survive 30 s, reconnecting at once each time (no storm backoff, no outage spent
// by the connections' lives).
func TestSessionFlakyLinkSurvives(t *testing.T) {
	if testing.Short() {
		t.Skip("30 s")
	}
	server := startSessionServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	session, err := DialSession(ctx, server.config())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	const life = 3 * time.Second
	start := time.Now()
	var last *Client
	var since, gapStart time.Time
	var worst time.Duration
	kills := 0
	var udp *UDPSession
	for time.Since(start) < 30*time.Second {
		// The user's traffic: a datagram every 5 ms (a UDP session ends with its connection; open another).
		if udp == nil {
			udp, _ = session.OpenUDP()
		}
		if udp != nil && udp.Send([]byte("flaky"), "192.0.2.1:443") != nil {
			udp = nil
		}
		select {
		case <-session.Done():
			t.Fatalf("session ended after %v, %d kills", time.Since(start).Round(time.Second), kills)
		default:
		}
		c := session.client.Load()
		if c != nil && c != last {
			if !gapStart.IsZero() {
				worst = max(worst, time.Since(gapStart))
			}
			last, since = c, time.Now()
		}
		if c != nil && c == last && time.Since(since) >= life {
			_ = c.Close()
			kills++
			gapStart, since = time.Now(), time.Now().Add(time.Hour)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("%d kills, %d reconnects, worst gap %v", kills, session.reconnects.Load(), worst)
	if worst >= 150*time.Millisecond {
		t.Fatalf("a gap of %v without a connection", worst)
	}
}

// TestSessionNetworkChangeDebounce (A1): updates that end on the path the socket already uses swap nothing; a
// change that ends elsewhere still swaps.
func TestSessionNetworkChangeDebounce(t *testing.T) {
	server := startSessionServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	wifi := netpath.Hint{Available: true, Name: "en1", Type: netpath.InterfaceWiFi}
	cell := netpath.Hint{Available: true, Name: "pdp_ip0", Type: netpath.InterfaceCellular}
	config := server.config()
	config.Hint = wifi
	session, err := DialSession(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	session.hintKnown.Store(true)
	session.hint.Store(&cell)
	session.hint.Store(&wifi)
	post(session.netCh)
	deadline := time.Now().Add(3 * time.Second)
	for session.pathDebounced.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := session.Counters().PathMigrations; session.pathDebounced.Load() != 1 || got != 0 {
		t.Fatalf("a flap back to the socket's path: %d debounced, %d swaps", session.pathDebounced.Load(), got)
	}
	if !session.NetworkChanged(cell) {
		t.Fatal("NetworkChanged returned false")
	}
	for session.Counters().PathMigrations != 1 && time.Now().Before(deadline.Add(3*time.Second)) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := session.Counters().PathMigrations; got != 1 {
		t.Fatalf("a real change: %d swaps, want 1", got)
	}
}
