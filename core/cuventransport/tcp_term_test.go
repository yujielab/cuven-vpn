package cuventransport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/http3"
)

// TestEgressMatchesForwardRules: the egress table is exactly the WireGuard path's forward rules (R1): every destination
// cuvenctl's CUVEN-FORWARD drops, the WireGuard subnets (NET4, NET6), and what forwarding never reaches, are refused;
// what forwarding reaches (public and private addresses) is allowed.
func TestEgressMatchesForwardRules(t *testing.T) {
	script, err := os.ReadFile("../../scripts/vps/cuvenctl")
	if err != nil {
		t.Fatal(err)
	}
	drops := regexp.MustCompile(`CUVEN-FORWARD -i "\$WG_IF" -d ([0-9a-f.:/]+) -j DROP`).FindAllStringSubmatch(string(script), -1)
	if len(drops) == 0 {
		t.Fatal("no CUVEN-FORWARD destination drop found in cuvenctl")
	}
	var scriptDrops []netip.Prefix
	for _, m := range drops {
		scriptDrops = append(scriptDrops, netip.MustParsePrefix(m[1]))
	}
	if !equalPrefixes(scriptDrops, forwardDrops) {
		t.Fatalf("cuvenctl drops %v, egress.go's forwardDrops %v", scriptDrops, forwardDrops)
	}
	net4 := regexp.MustCompile(`(?m)^\s*NET4=([0-9.]+)$`).FindStringSubmatch(string(script))
	net6 := regexp.MustCompile(`(?m)^\s*NET6=([0-9a-f:]+)$`).FindStringSubmatch(string(script))
	if net4 == nil || net6 == nil {
		t.Fatal("cuvenctl's NET4/NET6 not found")
	}
	subnets := []netip.Prefix{netip.MustParsePrefix(net4[1] + ".0/24"), netip.MustParsePrefix(net6[1] + ":/64")}
	if !equalPrefixes(subnets, wireGuardSubnets) {
		t.Fatalf("cuvenctl's subnets %v, egress.go's %v", subnets, wireGuardSubnets)
	}
	p := newEgressPolicy()
	p.ownFunc = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil }
	for address, want := range map[string]bool{
		"93.184.216.34:443": true, "10.0.0.5:80": true, "192.168.1.1:443": true, "[2001:db8::1]:443": true,
		"169.254.169.254:80": false, "10.66.66.7:22": false, "[fd66:66::2]:80": false, "127.0.0.1:22": false,
		"[::1]:22": false, "0.0.0.0:80": false, "224.0.0.1:80": false, "255.255.255.255:80": false,
		"[fe80::1]:80": false, "[ff02::1]:80": false, "203.0.113.10:22": false, "[::ffff:127.0.0.1]:22": false,
		"[::ffff:203.0.113.10]:443": false, "93.184.216.34:0": false,
	} {
		if got := p.allowed(netip.MustParseAddrPort(address)); got != want {
			t.Errorf("%s: allowed %v, want %v", address, got, want)
		}
	}
	// EgressAllow (tests and the lab) lifts exactly its prefixes.
	p.allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if !p.allowed(netip.MustParseAddrPort("127.0.0.1:8080")) || p.allowed(netip.MustParseAddrPort("[::1]:8080")) ||
		p.allowed(netip.MustParseAddrPort("169.254.169.254:80")) {
		t.Fatal("EgressAllow lifted the wrong destinations")
	}
}

func equalPrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// trmRelay starts a relay offering trm whose egress also allows loopback (the test's destinations).
func trmRelay(t *testing.T, cfg RelayConfig) *https3Fixture {
	t.Helper()
	f, _ := trmRelayCounters(t, cfg)
	return f
}

func trmRelayCounters(t *testing.T, cfg RelayConfig) (*https3Fixture, *RelayCounters) {
	t.Helper()
	cfg.EgressAllow = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	cfg.Negotiation.Offer = NegSetOf(NegTrm)
	counters := &RelayCounters{}
	return startHTTPS3Relay(t, cfg, HTTPS3Options{Counters: counters}), counters
}

// trmSession opens an authorized carrier session asking for trm and returns its authorization and whether the
// relay granted trm.
func trmSession(t *testing.T, client *h3Client, key []byte, ask NegSet) (string, bool) {
	t.Helper()
	authorization, err := HTTPS3Authorization(key, client.conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.http.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}, "Authorization": {authorization},
		ClientHeader: {ClientFeatures{Negotiates: true, Bits: ask}.Header()}}
	if err := stream.SendRequestHeader(&http.Request{Method: http.MethodConnect, Proto: ConnectUDPProtocol,
		Header: header, URL: &url.URL{Scheme: "https", Host: "relay.test:443", Path: ConnectUDPPathForKey(key)}}); err != nil {
		t.Fatal(err)
	}
	response, err := stream.ReadResponse()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("carrier session: %v %v", response, err)
	}
	return authorization, ParseRelayExtras(response.Header.Get(RelayXHeader)).Granted.Has(NegTrm)
}

// connectTCP opens a CONNECT stream to destination and returns it with the status.
func connectTCP(t *testing.T, client *h3Client, destination, authorization string) (*http3.RequestStream, int) {
	t.Helper()
	stream, err := client.http.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.SendRequestHeader(&http.Request{Method: http.MethodConnect, Header: http.Header{
		"Authorization": {authorization}}, Host: destination, URL: &url.URL{Host: destination}}); err != nil {
		t.Fatal(err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	return stream, response.StatusCode
}

// echoServer accepts TCP connections and echoes each line; it returns its address.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// TestTCPTermSplices: a session granted trm opens CONNECT streams that reach their destination both ways, with FIN
// carried as FIN; a refused egress is 403, an unreachable destination 502.
func TestTCPTermSplices(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	client := newH3Client(t, f.mustDial(t))
	authorization, granted := trmSession(t, client, key, NegSetOf(NegTrm))
	if !granted {
		t.Fatal("trm not granted")
	}
	echo := echoServer(t)
	stream, status := connectTCP(t, client, echo, authorization)
	if status != http.StatusOK {
		t.Fatalf("CONNECT got %d", status)
	}
	if _, err := stream.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stream).ReadString('\n')
	if err != nil || line != "hello\n" {
		t.Fatalf("echo: %q %v", line, err)
	}
	stream.Close() // FIN: the echo server sees EOF and closes, so the relay sends FIN back
	if _, err := io.ReadAll(stream); err != nil {
		t.Fatalf("after FIN: %v", err)
	}
	for destination, want := range map[string]int{
		"169.254.169.254:80": http.StatusForbidden, "10.66.66.2:80": http.StatusForbidden,
		"example.com:443": http.StatusForbidden, reservedClosedPort(t): http.StatusBadGateway,
	} {
		if _, status := connectTCP(t, client, destination, authorization); status != want {
			t.Errorf("CONNECT %s: %d, want %d", destination, status, want)
		}
	}
}

// TestTCPTermNeedsItsSession: CONNECT streams need a session granted trm on the same connection, with its
// authorization: without trm asked, on another connection, or with a wrong authorization, the decoy answers.
func TestTCPTermNeedsItsSession(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	echo := echoServer(t)
	plain := newH3Client(t, f.mustDial(t))
	authorization, granted := trmSession(t, plain, key, 0)
	if granted {
		t.Fatal("trm granted without being asked")
	}
	if _, status := connectTCP(t, plain, echo, authorization); status == http.StatusOK {
		t.Fatal("CONNECT served on a session without trm")
	}
	asked := newH3Client(t, f.mustDial(t))
	trmAuthorization, _ := trmSession(t, asked, key, NegSetOf(NegTrm))
	other := newH3Client(t, f.mustDial(t))
	if _, status := connectTCP(t, other, echo, trmAuthorization); status == http.StatusOK {
		t.Fatal("CONNECT served on a connection without the session")
	}
	if _, status := connectTCP(t, asked, echo, "Bearer wrong"); status == http.StatusOK {
		t.Fatal("CONNECT served with a wrong authorization")
	}
}

// TestTCPTermNotOfferedWithRemoteUpstream: a relay whose WireGuard upstream is not loopback never grants trm.
func TestTCPTermNotOfferedWithRemoteUpstream(t *testing.T) {
	h := newRelayHub(nil, RelayConfig{Upstream: netip.MustParseAddrPort("192.0.2.1:51820"),
		Negotiation: Negotiation{Offer: NegSetOf(NegTrm)}}, HTTPS3Options{}, true)
	if h.tcpTerm != nil || h.negotiation.Offer.Has(NegTrm) {
		t.Fatal("trm offered with a remote upstream")
	}
	_, _, granted, _ := h.negotiate(ClientFeatures{Negotiates: true, Bits: NegSetOf(NegTrm)}.Header())
	if granted.bits.Has(NegTrm) {
		t.Fatal("trm granted with a remote upstream")
	}
	h = newRelayHub(nil, RelayConfig{Upstream: netip.MustParseAddrPort("127.0.0.1:51820"), MaxPeers: 4,
		Negotiation: Negotiation{Offer: NegSetOf(NegTrm)}}, HTTPS3Options{}, true)
	if _, _, granted, _ := h.negotiateTCP(ClientFeatures{Negotiates: true, Bits: NegSetOf(NegTrm)}.Header()); granted.bits.Has(NegTrm) {
		t.Fatal("trm granted on the TCP carrier (slice 1: HTTPS/3 only)")
	}
}

// TestTCPTermLimits: at the global cap a new stream is refused with 503 (the device's SYN then goes through
// WireGuard); a session whose 128 places are taken closes its longest-idle stream for a newcomer instead (R1).
func TestTCPTermLimits(t *testing.T) {
	// R1's formula at the 32 KiB copy buffers it was written for (TestTCPTermLimitsBuffer covers larger ones).
	saved := TCPTermCopyBuffer.Load()
	TCPTermCopyBuffer.Store(32 << 10)
	t.Cleanup(func() { TCPTermCopyBuffer.Store(saved) })
	term := newTCPTermination(1, 3*tcpTermStreamCost, newEgressPolicy(), nil)
	if term.limit != 3 {
		t.Fatalf("limit %d, want min(1 × 128, budget / 64 KiB) = 3", term.limit)
	}
	s := term.newSession(t.Context(), "")
	var cancelled sync.Map
	stream := func(last int64) *termStream {
		st := &termStream{}
		st.cancel = func(error) { cancelled.Store(st, true) }
		st.last.Store(last)
		return st
	}
	for i := range 3 {
		if !s.admit(stream(int64(i))) {
			t.Fatalf("stream %d refused below the cap", i)
		}
	}
	if s.admit(stream(10)) {
		t.Fatal("a stream past the global cap was admitted (want 503)")
	}
	// The session's own bound: 128 places, the longest-idle one goes.
	term = newTCPTermination(2, 1<<40, newEgressPolicy(), nil)
	s = term.newSession(t.Context(), "")
	var oldest *termStream
	for i := range tcpTermSessionStreams {
		st := stream(int64(1000 + i))
		if i == 7 {
			st.last.Store(1) // the longest idle
			oldest = st
		}
		if !s.admit(st) {
			t.Fatalf("stream %d refused", i)
		}
	}
	if !s.admit(stream(5000)) {
		t.Fatal("a newcomer to a full session was refused instead of closing the longest-idle stream")
	}
	if _, ok := cancelled.Load(oldest); !ok {
		t.Fatal("the longest-idle stream was not closed")
	}
	if got := term.active.Load(); got != tcpTermSessionStreams {
		t.Fatalf("%d active, want %d", got, tcpTermSessionStreams)
	}
	s.close()
}

// TestTCPTermFairShare: a few busy sessions cannot hold every place of the global cap. At the cap, a session below its
// share (the cap over the sessions holding streams, itself included) takes the place of the longest-idle stream of the
// session holding the most; a session at its share is refused (503). A lone session may use the whole cap.
func TestTCPTermFairShare(t *testing.T) {
	term := newTCPTermination(4, 1<<40, newEgressPolicy(), nil)
	term.limit = 5
	var mu sync.Mutex
	causes := map[*termStream]error{}
	stream := func(last int64) *termStream {
		st := &termStream{}
		st.cancel = func(cause error) { mu.Lock(); causes[st] = cause; mu.Unlock() }
		st.last.Store(last)
		return st
	}
	closedFor := func(st *termStream) error { mu.Lock(); defer mu.Unlock(); return causes[st] }
	a, b, c := term.newSession(t.Context(), "a"), term.newSession(t.Context(), "b"), term.newSession(t.Context(), "c")
	as := make([]*termStream, 5)
	for i := range as {
		as[i] = stream(int64(10 + i)) // as[0] has been idle longest
		if !a.admit(as[i]) {
			t.Fatalf("a lone session was refused its stream %d below the cap", i)
		}
	}
	// b's share is 5/2 = 2: it takes a's two longest-idle places, then no more.
	bs := []*termStream{stream(100), stream(101)}
	for i, st := range bs {
		if !b.admit(st) {
			t.Fatalf("b was refused its stream %d below its share", i)
		}
		if got := closedFor(as[i]); got != errTCPTermShare {
			t.Fatalf("a's stream %d (idle rank %d) closed with %v, want %v", i, i, got, errTCPTermShare)
		}
	}
	if b.admit(stream(102)) {
		t.Fatal("b took a place at the cap while holding its share")
	}
	if a.admit(stream(103)) {
		t.Fatal("a took a place back at the cap while holding more than its share")
	}
	// c's share is 5/3 = 1: one place, from a (3 streams), not b (2).
	if !c.admit(stream(104)) {
		t.Fatal("c was refused its first stream below its share")
	}
	if got := closedFor(as[2]); got != errTCPTermShare {
		t.Fatalf("a's longest-idle remaining stream closed with %v, want %v", got, errTCPTermShare)
	}
	if c.admit(stream(105)) {
		t.Fatal("c took a second place at the cap")
	}
	if got := [3]int{len(a.streams), len(b.streams), len(c.streams)}; got != [3]int{2, 2, 1} {
		t.Fatalf("streams a, b, c = %v, want [2 2 1]", got)
	}
	if got := term.active.Load(); got != 5 {
		t.Fatalf("%d active, want the cap, 5", got)
	}
	// A closed stream's handler still leaves: its place was given away already, so nothing is freed twice.
	a.leave(as[0])
	if got := term.active.Load(); got != 5 {
		t.Fatalf("%d active after a given-away stream left, want 5", got)
	}
	// A session whose streams all left holds no share: below the cap, places are anyone's again.
	for _, st := range bs {
		b.leave(st)
	}
	if _, ok := term.holders[b]; ok || term.active.Load() != 3 {
		t.Fatalf("b still a holder (%v) or %d active, want 3", ok, term.active.Load())
	}
	if !c.admit(stream(106)) || !c.admit(stream(107)) {
		t.Fatal("c was refused below the cap")
	}
	// More sessions than places: a share of 1 never evicts a session holding 1.
	term = newTCPTermination(4, 1<<40, newEgressPolicy(), nil)
	term.limit = 2
	x, y, z := term.newSession(t.Context(), "x"), term.newSession(t.Context(), "y"), term.newSession(t.Context(), "z")
	xs, ys := stream(1), stream(2)
	if !x.admit(xs) || !y.admit(ys) {
		t.Fatal("refused below the cap")
	}
	if z.admit(stream(3)) {
		t.Fatal("z took a place from a session holding only its share")
	}
	if closedFor(xs) != nil || closedFor(ys) != nil {
		t.Fatal("a stream was closed for z")
	}
	// A closed session takes no place.
	x.close()
	if x.admit(stream(4)) {
		t.Fatal("a closed session was admitted")
	}
}

// TestTCPTermShareConcurrent: sessions admitting and leaving at once keep the count within the cap and end at zero
// (run with -race).
func TestTCPTermShareConcurrent(t *testing.T) {
	term := newTCPTermination(4, 1<<40, newEgressPolicy(), nil)
	term.limit = 16
	var wg sync.WaitGroup
	var over atomic.Bool
	for i := range 8 {
		s := term.newSession(t.Context(), "s")
		for j := range 8 {
			wg.Go(func() {
				for k := range 200 {
					st := &termStream{cancel: func(error) {}}
					st.last.Store(int64(i*10000 + j*1000 + k))
					if s.admit(st) {
						if term.active.Load() > term.limit {
							over.Store(true)
						}
						s.leave(st)
					}
				}
			})
		}
	}
	wg.Wait()
	if over.Load() {
		t.Fatal("more streams than the cap were admitted")
	}
	if got := term.active.Load(); got != 0 || len(term.holders) != 0 {
		t.Fatalf("%d active and %d holders after every stream left, want 0", got, len(term.holders))
	}
}

// TestTCPTermEarlyBearer: an early session's bearer is set once its handshake is confirmed. One that cannot be
// computed settles the session at once with "" (its streams are answered 503, not after a 2 s wait each), and a
// session that ends first never computes it.
func TestTCPTermEarlyBearer(t *testing.T) {
	term := newTCPTermination(4, 1<<40, newEgressPolicy(), nil)
	confirmed := make(chan struct{})
	close(confirmed)
	s := term.newPendingSession(t.Context())
	s.authorizeWhenConfirmed(t.Context(), confirmed, func() (string, error) { return "", errors.New("no exporter") })
	start := time.Now()
	if authorization, ok := s.awaitAuthorization(t.Context()); !ok || authorization != "" {
		t.Fatalf("after a failed bearer: %q, %v; want \"\", true", authorization, ok)
	}
	if waited := time.Since(start); waited >= tcpTermAuthorizationWait/2 {
		t.Fatalf("a stream waited %v for a bearer that failed", waited)
	}
	s = term.newPendingSession(t.Context())
	s.authorizeWhenConfirmed(t.Context(), confirmed, func() (string, error) { return "Bearer b", nil })
	if authorization, ok := s.awaitAuthorization(t.Context()); !ok || authorization != "Bearer b" {
		t.Fatalf("after a computed bearer: %q, %v; want the bearer", authorization, ok)
	}
	ctx, cancel := context.WithCancel(t.Context())
	s = term.newPendingSession(ctx)
	cancel()
	s.authorizeWhenConfirmed(ctx, make(chan struct{}), func() (string, error) {
		t.Error("a bearer was computed for a session that ended before its handshake was confirmed")
		return "Bearer b", nil
	})
	if _, ok := s.awaitAuthorization(t.Context()); ok {
		t.Fatal("an ended session's stream got a bearer")
	}
}

// TestTCPTermNoBearerAnswers503: on a connection whose carrier session was authorized, a CONNECT stream with no bearer
// to compare (not computable, or the session ended) is answered 503, never the decoy's (an older client resets the
// app's connection on a decoy answer). A wrong bearer is still the decoy's.
func TestTCPTermNoBearerAnswers503(t *testing.T) {
	counters := &RelayCounters{}
	h := &https3Relay{hub: &relayHub{counters: counters}}
	term := newTCPTermination(4, 1<<40, newEgressPolicy(), nil)
	connect := func(s *tcpTermSession, authorization string) (bool, *httptest.ResponseRecorder) {
		slot := &https3Slot{}
		slot.trm.Store(s)
		r := (&http.Request{Method: http.MethodConnect, Proto: "HTTP/3.0", Host: "192.0.2.1:443", Header: http.Header{}}).
			WithContext(context.WithValue(t.Context(), https3SlotKey{}, slot))
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		return h.serveConnectTCP(w, r), w
	}
	failed := term.newPendingSession(t.Context())
	failed.setAuthorization("")
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for name, s := range map[string]*tcpTermSession{"failed bearer": failed, "ended session": term.newPendingSession(ended)} {
		for _, authorization := range []string{"", "Bearer b"} {
			served, w := connect(s, authorization)
			if !served || w.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s, Authorization %q: served %v, status %d; want 503", name, authorization, served, w.Code)
			}
		}
	}
	if got := counters.CarrierTCPRefused.Load(); got != 4 {
		t.Fatalf("carrier_tcp_refused %d, want 4", got)
	}
	if served, _ := connect(term.newSession(t.Context(), "Bearer b"), "Bearer x"); served {
		t.Fatal("a CONNECT with a wrong bearer was not left to the decoy")
	}
}

// TestTCPTermSessionEndClosesStreams: when the carrier session ends, its terminated connections are reset.
func TestTCPTermSessionEndClosesStreams(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	client := newH3Client(t, f.mustDial(t))
	authorization, _ := trmSession(t, client, key, NegSetOf(NegTrm))
	echo := echoServer(t)
	stream, status := connectTCP(t, client, echo, authorization)
	if status != http.StatusOK {
		t.Fatalf("CONNECT got %d", status)
	}
	_ = client.conn.CloseWithError(0, "")
	done := make(chan error, 1)
	go func() { _, err := io.ReadAll(stream); done <- err }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived its connection")
	}
}

// TestTCPTermLeavesFromExitAddress: with an exit address of the destination's family, the relay's dial leaves from it
// (installer --exit-address); a destination of the other family uses the default.
func TestTCPTermLeavesFromExitAddress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan net.Addr, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			seen <- c.RemoteAddr()
			c.Close()
		}
	}()
	dial := exitDialer([]netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.2")})
	c, err := dial(t.Context(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if from := (<-seen).(*net.TCPAddr).IP.String(); from != "127.0.0.2" {
		t.Fatalf("the destination saw %s, want the exit address 127.0.0.2", from)
	}
}

// TestTCPTermDownlinkController: a session granted trm runs the loss-tolerant downlink controller (BBRv1 through
// patch 19, counted in carrier_cc_bbr1); a session without trm keeps the relay-wide one.
func TestTCPTermDownlinkController(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f, counters := trmRelayCounters(t, RelayConfig{Key: key})
	if _, granted := trmSession(t, newH3Client(t, f.mustDial(t)), key, 0); granted {
		t.Fatal("trm granted unasked")
	}
	if n := counters.CarrierCCBBR1.Load(); n != 0 {
		t.Fatalf("a session without trm got BBRv1 (%d)", n)
	}
	if _, granted := trmSession(t, newH3Client(t, f.mustDial(t)), key, NegSetOf(NegTrm)); !granted {
		t.Fatal("trm not granted")
	}
	if n := counters.CarrierCCBBR1.Load(); n != 1 {
		t.Fatalf("carrier_cc_bbr1 %d after a trm session, want 1 (the real switch must succeed)", n)
	}
}

// TestApplyTrmDownlink: only trm without a downlink grant of its own (tcc, bb3) is switched; a failed or panicking
// switch is not counted and leaves the session as it was.
func TestApplyTrmDownlink(t *testing.T) {
	old := trmSwitch
	t.Cleanup(func() { trmSwitch = old })
	var calls int
	var result error
	trmSwitch = func(*quic.Conn, congestion.Controller) error { calls++; return result }
	h := &relayHub{counters: &RelayCounters{}}
	conn := &quic.Conn{}
	for _, c := range []struct {
		bits NegSet
		want bool
	}{{0, false}, {NegSetOf(NegTrm, NegBB3), false}, {NegSetOf(NegTrm, NegTCC), false}, {NegSetOf(NegTrm), true}} {
		calls = 0
		if got := h.applyTrmDownlink(conn, grant{bits: c.bits}); got != c.want || (calls == 1) != c.want {
			t.Fatalf("%v: switched %v (%d calls), want %v", c.bits, got, calls, c.want)
		}
	}
	result = errors.New("refused")
	if h.applyTrmDownlink(conn, grant{bits: NegSetOf(NegTrm)}) {
		t.Fatal("a failed switch reported success")
	}
	trmSwitch = func(*quic.Conn, congestion.Controller) error { panic("boom") }
	if h.applyTrmDownlink(conn, grant{bits: NegSetOf(NegTrm)}) {
		t.Fatal("a panicking switch reported success")
	}
	if n := h.counters.CarrierCCBBR1.Load(); n != 1 {
		t.Fatalf("carrier_cc_bbr1 %d, want 1 (only the successful switch)", n)
	}
}

// TestApplyTrmDownlinkWhenConfirmed (R1): a 快速恢复连接 session granted trm gets the controller once its handshake
// is confirmed, not before; a session that ends first gets nothing.
func TestApplyTrmDownlinkWhenConfirmed(t *testing.T) {
	old := trmSwitch
	t.Cleanup(func() { trmSwitch = old })
	var calls atomic.Int32
	trmSwitch = func(*quic.Conn, congestion.Controller) error { calls.Add(1); return nil }
	h := &relayHub{counters: &RelayCounters{}}
	confirmed := make(chan struct{})
	done := h.applyTrmDownlinkWhenConfirmed(t.Context(), &quic.Conn{}, grant{bits: NegSetOf(NegTrm)}, confirmed)
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("switched before the handshake was confirmed")
	}
	close(confirmed)
	<-done
	if calls.Load() != 1 || h.counters.CarrierCCBBR1.Load() != 1 {
		t.Fatalf("after confirmation: %d switches, carrier_cc_bbr1 %d; want 1 and 1", calls.Load(), h.counters.CarrierCCBBR1.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	done = h.applyTrmDownlinkWhenConfirmed(ctx, &quic.Conn{}, grant{bits: NegSetOf(NegTrm)}, make(chan struct{}))
	cancel()
	<-done
	if calls.Load() != 1 {
		t.Fatal("switched a session that ended before confirmation")
	}
}

// TestTrmControllerFollowsBBR3: with TrmBBR3 (the relay's -bbr3-experimental, or the gate) a trm session gets BBRv3
// and counts in carrier_cc_bbr3; without it BBRv1 in carrier_cc_bbr1. End to end, through patch 19.
func TestTrmControllerFollowsBBR3(t *testing.T) {
	for _, on := range []bool{false, true} {
		old := TrmBBR3
		TrmBBR3 = func() bool { return on }
		key := bytes.Repeat([]byte{7}, KeySize)
		f, counters := trmRelayCounters(t, RelayConfig{Key: key})
		if _, granted := trmSession(t, newH3Client(t, f.mustDial(t)), key, NegSetOf(NegTrm)); !granted {
			t.Fatal("trm not granted")
		}
		bbr1, bbr3 := counters.CarrierCCBBR1.Load(), counters.CarrierCCBBR3.Load()
		if on && (bbr3 != 1 || bbr1 != 0) || !on && (bbr1 != 1 || bbr3 != 0) {
			t.Errorf("TrmBBR3 %v: carrier_cc_bbr1 %d, carrier_cc_bbr3 %d", on, bbr1, bbr3)
		}
		if c, _ := trmController(nil); on != (fmt.Sprintf("%T", c) == fmt.Sprintf("%T", bbr3NewQUICForTest())) {
			t.Errorf("TrmBBR3 %v: controller %T", on, c)
		}
		TrmBBR3 = old
	}
}

// TestTCPTermRaisesStreamWindow: every spliced CONNECT stream gets the carrier's raised receive window right after
// its 200, so an upload never waits on auto-tuning (shape's stalled run); refused streams get none.
func TestTCPTermRaisesStreamWindow(t *testing.T) {
	old := raiseConnectWindow
	t.Cleanup(func() { raiseConnectWindow = old })
	var raised atomic.Int32
	raiseConnectWindow = func(w http.ResponseWriter) { raised.Add(1); old(w) }
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	client := newH3Client(t, f.mustDial(t))
	authorization, _ := trmSession(t, client, key, NegSetOf(NegTrm))
	if _, status := connectTCP(t, client, echoServer(t), authorization); status != http.StatusOK {
		t.Fatalf("CONNECT got %d", status)
	}
	if _, status := connectTCP(t, client, "169.254.169.254:80", authorization); status != http.StatusForbidden {
		t.Fatalf("CONNECT to metadata got %d", status)
	}
	deadline := time.Now().Add(2 * time.Second)
	for raised.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := raised.Load(); n != 1 {
		t.Fatalf("%d streams raised, want 1 (the spliced one)", n)
	}
}

// TestTCPTermUploadNotWindowBound: uploads through CONNECT streams at 80 ms RTT are not held to the persona's starting
// stream window (shape's stalled trm run: ~33 KB per RTT, 3.3 Mbit/s). Three sequential 2 MiB uploads beside a
// running download must each pass 10 Mbit/s: a window stuck at 64 KiB gives about 3; a healthy run gives 60 or more.
func TestTCPTermUploadNotWindowBound(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	via := *f
	via.addr = newLossyDelayProxy(t, f.addr, 40*time.Millisecond, 0)
	client := newH3Client(t, via.mustDial(t))
	authorization, _ := trmSession(t, client, key, NegSetOf(NegTrm))
	sink, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	got := make(chan int64, 4)
	go func() {
		for {
			c, err := sink.Accept()
			if err != nil {
				return
			}
			go func() { n, _ := io.Copy(io.Discard, c); got <- n; c.Close() }()
		}
	}()
	source, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	go func() {
		c, err := source.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		chunk := make([]byte, 32<<10)
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	down, status := connectTCP(t, client, source.Addr().String(), authorization)
	if status != http.StatusOK {
		t.Fatalf("download CONNECT got %d", status)
	}
	go func() { _, _ = io.Copy(io.Discard, down) }()
	const size = 2 << 20
	for i := range 3 {
		stream, status := connectTCP(t, client, sink.Addr().String(), authorization)
		if status != http.StatusOK {
			t.Fatalf("upload %d: CONNECT got %d", i, status)
		}
		chunk := make([]byte, 16<<10)
		start := time.Now()
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := stream.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		stream.Close()
		if n := <-got; n != size {
			t.Fatalf("upload %d: %d bytes arrived", i, n)
		}
		if rate := float64(size) * 8 / time.Since(start).Seconds() / 1e6; rate < 10 {
			t.Fatalf("upload %d: %.1f Mbit/s at 80 ms RTT, held to a small stream window", i, rate)
		} else {
			t.Logf("upload %d: %.0f Mbit/s", i, rate)
		}
	}
}

// TestEgressFailsClosed (batch 15 review): when the host's own addresses cannot be read (the installer's sandbox
// without AF_NETLINK), every destination is refused, never allowed; once they can be read again, the table applies.
func TestEgressFailsClosed(t *testing.T) {
	p := newEgressPolicy()
	failing := true
	p.ownFunc = func() ([]netip.Addr, error) {
		if failing {
			return nil, errors.New("netlinkrib: address family not supported by protocol")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	for _, address := range []string{"93.184.216.34:443", "203.0.113.10:22", "[2001:db8::1]:443"} {
		if p.allowed(netip.MustParseAddrPort(address)) {
			t.Fatalf("%s allowed while the host's addresses cannot be read", address)
		}
	}
	failing = false
	p.mu.Lock()
	p.ownAt = time.Time{} // the next check reads again
	p.mu.Unlock()
	if !p.allowed(netip.MustParseAddrPort("93.184.216.34:443")) || p.allowed(netip.MustParseAddrPort("203.0.113.10:22")) {
		t.Fatal("after recovery the table does not apply")
	}
}

// TestTCPTermRefusesToStartWithoutHostAddresses: a relay offering trm that cannot read its addresses does not start,
// and says AF_NETLINK; HostAddresses fails the same way for -exit-address.
func TestTCPTermRefusesToStartWithoutHostAddresses(t *testing.T) {
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("address family not supported by protocol") }
	if _, err := HostAddresses(); err == nil || !strings.Contains(err.Error(), "AF_NETLINK") {
		t.Fatalf("HostAddresses: %v", err)
	}
	cert := newTestCertificate(t)
	err := ServeHTTPS3Relay(t.Context(), localSocket(t), cert.server, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize),
		Upstream: netip.MustParseAddrPort("127.0.0.1:51820"), Negotiation: Negotiation{Offer: NegSetOf(NegTrm)}},
		HTTPS3Options{})
	if err == nil || !strings.Contains(err.Error(), "AF_NETLINK") {
		t.Fatalf("a relay offering trm started without its own addresses: %v", err)
	}
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	if _, err := HostAddresses(); err == nil {
		t.Fatal("no address at all was accepted")
	}
}

// selfConn is a net.Conn whose local and remote addresses are the same IP (a dial that reached an own address the
// egress policy had not seen yet).
type selfConn struct{ net.Conn }

func (selfConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 40000}
}
func (selfConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 22} }

// TestTCPTermRefusesDialedSelf (R1): a dial that lands on one of the host's own addresses, one that appeared between
// the egress policy's refreshes, is refused with 403 and counted as refused, whatever the table said.
func TestTCPTermRefusesDialedSelf(t *testing.T) {
	counters := &RelayCounters{}
	egress := newEgressPolicy()
	egress.ownFunc = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.99")}, nil }
	term := newTCPTermination(4, 1<<40, egress, counters)
	term.dial = func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return selfConn{a}, nil
	}
	s := term.newSession(t.Context(), "")
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodConnect, "https://relay.test", nil)
	r.Host = "93.184.216.34:22" // allowed by the table: the host's addresses it knows do not include it
	s.serveConnectTCP(w, r, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("a dial that reached an own address got %d, want 403", w.Code)
	}
	if counters.CarrierTCPRefused.Load() != 1 || counters.CarrierTCPStreams.Load() != 0 {
		t.Fatalf("refused %d, streams %d", counters.CarrierTCPRefused.Load(), counters.CarrierTCPStreams.Load())
	}
	if term.active.Load() != 0 {
		t.Fatal("the refused stream kept its place")
	}
}

// exitConn is a dial bound to an exit address that reached another of the host's addresses (local != remote).
type exitConn struct{ net.Conn }

func (exitConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("203.0.113.20"), Port: 40000}
}
func (exitConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 22} }

// TestTCPTermBoundExitRefusesOwnAddress (lead's nit on 18ae09b3): with dials bound to an exit address, a dial that
// reached another own address (the entry) is refused although local != remote; a host whose addresses cannot be read
// then refuses too. A destination outside the host, through a bound exit, is spliced in
// TestTCPTermLeavesFromExitAddress.
func TestTCPTermBoundExitRefusesOwnAddress(t *testing.T) {
	for _, c := range []struct {
		name   string
		own    func() ([]netip.Addr, error)
		remote string
		want   int
	}{
		{"entry address", func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.20")}, nil
		}, "203.0.113.10", http.StatusForbidden},
		{"addresses unreadable", func() ([]netip.Addr, error) { return nil, errors.New("no AF_NETLINK") },
			"203.0.113.10", http.StatusForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			egress := newEgressPolicy()
			egress.ownFunc = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.99")}, nil }
			term := newTCPTermination(4, 1<<40, egress, &RelayCounters{})
			term.bound = true
			term.dial = func(context.Context, string) (net.Conn, error) {
				a, b := net.Pipe()
				t.Cleanup(func() { a.Close(); b.Close() })
				egress.ownFunc = c.own // the host's addresses as read after the dial
				return exitConn{a}, nil
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodConnect, "https://relay.test", nil)
			r.Host = "93.184.216.34:22"
			term.newSession(t.Context(), "").serveConnectTCP(w, r, nil)
			if w.Code != c.want {
				t.Fatalf("got %d, want %d", w.Code, c.want)
			}
		})
	}
}

// A larger copy buffer counts its real cost against the global cap: 2 × TCPTermCopyBuffer per stream.
func TestTCPTermLimitsBuffer(t *testing.T) {
	saved := TCPTermCopyBuffer.Load()
	TCPTermCopyBuffer.Store(64 << 10)
	t.Cleanup(func() { TCPTermCopyBuffer.Store(saved) })
	if term := newTCPTermination(1, 6*tcpTermStreamCost, newEgressPolicy(), nil); term.limit != 3 {
		t.Fatalf("limit %d, want budget / 128 KiB = 3", term.limit)
	}
}

// TestTCPTermConcurrentStreams: an authorized trm session may hold more TCP connections open at once than the
// listener's 16 streams (quic-go patch 27, raised at the grant: TCP-TERM.md). 20 CONNECT streams, all held open,
// all open; with the raise off (-tcp-termination-streams=0, what 0.2.1 did by omission) the 16th waits for credit.
func TestTCPTermConcurrentStreams(t *testing.T) {
	const streams = 20
	open := func(t *testing.T, timeout time.Duration) int {
		key := bytes.Repeat([]byte{7}, KeySize)
		f := trmRelay(t, RelayConfig{Key: key})
		client := newH3Client(t, f.mustDial(t))
		authorization, granted := trmSession(t, client, key, NegSetOf(NegTrm))
		if !granted {
			t.Fatal("trm not granted")
		}
		echo := echoServer(t)
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		opened := 0
		for range streams {
			stream, err := client.http.OpenRequestStream(ctx)
			if err != nil {
				break // no stream credit within the timeout
			}
			if err := stream.SendRequestHeader((&http.Request{Method: http.MethodConnect, Header: http.Header{
				"Authorization": {authorization}}, Host: echo, URL: &url.URL{Host: echo}}).WithContext(ctx)); err != nil {
				t.Fatal(err)
			}
			response, err := stream.ReadResponse()
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("stream %d: %v %v", opened, response, err)
			}
			opened++ // held open: never closed before the test ends
		}
		return opened
	}
	if got := open(t, 10*time.Second); got != streams {
		t.Fatalf("%d of %d concurrent CONNECT streams opened", got, streams)
	}
	saved := TCPTermRaiseStreams.Load()
	TCPTermRaiseStreams.Store(0)
	t.Cleanup(func() { TCPTermRaiseStreams.Store(saved) })
	if got := open(t, time.Second); got != 15 { // 16, less the carrier session's own stream
		t.Fatalf("with the raise off %d streams opened, want the listener's 15", got)
	}
}
