package cuventransport

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

// A request on no relay connection is never refused a hold.
func TestHoldConnectionOutsideQUIC(t *testing.T) {
	release, ok := HoldConnection(httptest.NewRequest("POST", "/", nil), 8*time.Second)
	if !ok || release == nil {
		t.Fatal("hold refused")
	}
	release()
	release()
}

// testRoutes answers GET /route and counts what it was offered.
type testRoutes struct {
	offered atomic.Int32
	lastTLS atomic.Uint32
}

func (r *testRoutes) ServeRoute(w http.ResponseWriter, req *http.Request) bool {
	r.offered.Add(1)
	if req.TLS != nil {
		r.lastTLS.Store(uint32(req.TLS.Version))
	}
	if req.URL.Path != "/route" {
		return false
	}
	w.WriteHeader(http.StatusTeapot)
	io.WriteString(w, "route")
	return true
}

// An HTTPS relay without relay keys serves its routes and the decoy; without
// routes it refuses to start.
func TestEmptyRingWithRoutes(t *testing.T) {
	routes := &testRoutes{}
	ring, err := NewKeyRing(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := startHTTPS3Relay(t, RelayConfig{KeyRing: ring}, HTTPS3Options{Routes: routes})
	client := newH3Client(t, f.mustDial(t))
	if response, body := get(t, client, http.MethodGet, "/route"); response.StatusCode != http.StatusTeapot || body != "route" {
		t.Fatalf("route: %d %q", response.StatusCode, body)
	}
	if response, body := get(t, client, http.MethodGet, "/other"); response.StatusCode != http.StatusNotFound || body != "" { // the persona's empty 404
		t.Fatalf("decoy: %d %q", response.StatusCode, body)
	}
	// CONNECT-UDP with a key the ring does not hold reaches the decoy.
	if _, status := connectUDP(t, client, ConnectUDPPathForKey(ringKey(1)), "Bearer x"); status != http.StatusNotFound {
		t.Fatalf("CONNECT-UDP got %d", status)
	}
	// Keys added later are served.
	if _, _, err := ring.Replace(ringKeys(1)); err != nil {
		t.Fatal(err)
	}
	stream, codec := authorize(t, newH3Client(t, f.mustDial(t)), ringKey(1))
	exchangeProbe(t, stream, codec)

	cert := newTestCertificate(t)
	upstream := socketAddr(localSocket(t))
	for name, cfg := range map[string]RelayConfig{
		"empty ring": {KeyRing: ring, Upstream: upstream},
		"no keys":    {Upstream: upstream},
	} {
		if name == "empty ring" {
			ring, _ = NewKeyRing(nil)
			cfg.KeyRing = ring
		}
		err := ServeHTTPS3Relay(t.Context(), localSocket(t), cert.server, cfg, HTTPS3Options{})
		if err == nil || !strings.Contains(err.Error(), "needs a relay key or an enrollment route") {
			t.Fatalf("%s without routes: %v", name, err)
		}
	}
	// Without keys and a ring, Routes alone is enough.
	g := startHTTPS3Relay(t, RelayConfig{}, HTTPS3Options{Routes: routes})
	if response, _ := get(t, newH3Client(t, g.mustDial(t)), http.MethodGet, "/route"); response.StatusCode != http.StatusTeapot {
		t.Fatalf("route without keys: %d", response.StatusCode)
	}
}

// Over TCP, the routes see TLS 1.3 requests after the carrier and before the
// decoy; a carrier-shaped POST never reaches them.
func TestTCPRoutes(t *testing.T) {
	routes := &testRoutes{}
	f := tcpStartRelay(t, RelayConfig{Key: ringKey(1)}, HTTPS3Options{Routes: routes})
	client := f.dialTCP(t)
	request := func(method, path string, header http.Header) *http.Response {
		t.Helper()
		req := &http.Request{
			Method: method, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: path},
			Host: "relay.test", Header: header, Body: http.NoBody,
		}
		response, err := client.http.RoundTrip(req.WithContext(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		return response
	}
	if response := request(http.MethodGet, "/route", nil); response.StatusCode != http.StatusTeapot ||
		response.Header.Get("Alt-Svc") != "" || routes.lastTLS.Load() != tls.VersionTLS13 {
		t.Fatalf("route over TCP: %d", response.StatusCode)
	}
	if response := request(http.MethodGet, "/", nil); response.StatusCode != http.StatusNotFound || response.Header.Get("Alt-Svc") == "" {
		t.Fatalf("decoy over TCP: %d", response.StatusCode)
	}
	offered := routes.offered.Load()
	carrierShaped := http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}}
	if response := request(http.MethodPost, "/route", carrierShaped); response.StatusCode != http.StatusNotFound ||
		routes.offered.Load() != offered {
		t.Fatalf("carrier-shaped POST: %d, offered to the routes", response.StatusCode)
	}
	// The carrier still works.
	stream := client.open(t, ringKey(1), "")
	stream.exchangeProbe(t)

	// TLS 1.2 never reaches the routes.
	config := f.cert.client("h2")
	config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	conn, err := tls.Dial("tcp4", f.tcp, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.ConnectionState().Version != tls.VersionTLS12 {
		t.Fatal("not TLS 1.2")
	}
	old, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	client.http = old
	offered = routes.offered.Load()
	if response := request(http.MethodGet, "/route", nil); response.StatusCode != http.StatusNotFound || routes.offered.Load() != offered {
		t.Fatalf("TLS 1.2: %d, offered to the routes", response.StatusCode)
	}
}

// A held connection is not evicted when a validated newcomer needs room; a
// second hold in its IP bucket and a ninth hold in the relay are refused;
// a hold ends at max or on release.
func TestHoldConnection(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(3, 10)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted := make(map[*https3Slot]bool)
	admit := func(ip string) *https3Slot {
		t.Helper()
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(ip + ":1")), AddrVerified: true})
		if err != nil {
			return nil
		}
		slot := slotCtx.Value(https3SlotKey{}).(*https3Slot)
		return slot
	}
	serve := func(slot *https3Slot, age time.Duration) {
		t.Helper()
		if !slot.serve(nil, time.Now().Add(-age), func() { evicted[slot] = true }, true) {
			t.Fatal("served connection refused")
		}
	}
	held := admit("192.0.2.1")
	serve(held, 5*time.Second)
	request := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(context.WithValue(ctx, https3SlotKey{}, held))
	release, ok := HoldConnection(request, 8*time.Second)
	if !ok {
		t.Fatal("hold refused")
	}
	sameBucket := admit("192.0.2.1")
	serve(sameBucket, 4*time.Second)
	if _, ok := sameBucket.hold(time.Now(), time.Second); ok {
		t.Fatal("a second hold in one IP bucket")
	}
	other := admit("198.51.100.1")
	serve(other, 3*time.Second)
	// The budget is full: the newcomer, served, evicts the oldest connection
	// that is not held.
	newcomer := admit("203.0.113.1")
	if newcomer == nil {
		t.Fatal("newcomer refused")
	}
	serve(newcomer, 0)
	if evicted[held] || !evicted[sameBucket] {
		t.Fatal("eviction took the held connection")
	}
	release()
	release()
	a.mu.Lock()
	heldTotal, heldBuckets := a.holds.total, len(a.holds.perBucket)
	a.mu.Unlock()
	if heldTotal != 0 || heldBuckets != 0 {
		t.Fatal("release left the hold counted")
	}
	if next := admit("203.0.113.2"); next == nil || !next.serve(nil, time.Now(), func() {}, true) || !evicted[held] {
		t.Fatal("a released connection is still exempt")
	}

	// At most eight holds in the relay; a hold ends by itself at max.
	big := newHTTPS3Admission(64, 10)
	var slots []*https3Slot
	for i := range 9 {
		slotCtx, err := big.connContext(ctx, &quic.ClientInfo{
			RemoteAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, byte(i)), Port: 1}, AddrVerified: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, slotCtx.Value(https3SlotKey{}).(*https3Slot))
	}
	for i, slot := range slots {
		_, ok := slot.hold(time.Now(), 100*time.Millisecond)
		if ok != (i < 8) {
			t.Fatalf("hold %d: ok %v", i+1, ok)
		}
	}
	time.Sleep(300 * time.Millisecond)
	big.mu.Lock()
	heldTotal = big.holds.total
	big.mu.Unlock()
	if heldTotal != 0 {
		t.Fatalf("%d holds outlived their maximum", heldTotal)
	}
	if _, ok := slots[8].hold(time.Now(), time.Hour); !ok {
		t.Fatal("hold refused after the others ended")
	}
	if slots[8].held.until.Sub(time.Now()) > maxHoldDuration {
		t.Fatal("a hold exceeds ten seconds")
	}
	cancel()
	waitAdmissionEmpty(t, a)
	waitAdmissionEmpty(t, big)
}

// Over TCP too, a held connection is not evicted when a newcomer needs room,
// and a second hold in one IP bucket is refused.
func TestHoldConnectionTCP(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newTCPAdmission(3, 2)
	old := time.Now().Add(-5 * time.Second)
	heldConn, otherConn := testTCPConn("192.0.2.1"), testTCPConn("198.51.100.1")
	held := a.admit(heldConn, old)
	if held == nil || a.admit(otherConn, old.Add(time.Second)) == nil {
		t.Fatal("connection refused")
	}
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request = request.WithContext(context.WithValue(request.Context(), h2ConnKey{}, &h2ConnState{slot: held}))
	release, ok := HoldConnection(request, 8*time.Second)
	if !ok {
		t.Fatal("hold refused")
	}
	sameBucket := a.admit(testTCPConn("192.0.2.1"), time.Now())
	if sameBucket == nil {
		t.Fatal("connection refused")
	}
	if _, ok := sameBucket.hold(time.Now(), time.Second); ok {
		t.Fatal("a second hold in one IP bucket")
	}
	// The total is full: the newcomer evicts the oldest connection that is not held.
	if a.admit(testTCPConn("203.0.113.1"), time.Now()) == nil || heldConn.closed.Load() || !otherConn.closed.Load() {
		t.Fatal("eviction took the held connection")
	}
	release()
	release()
	a.mu.Lock()
	heldTotal, heldBuckets := a.holds.total, len(a.holds.perBucket)
	a.mu.Unlock()
	if heldTotal != 0 || heldBuckets != 0 {
		t.Fatal("release left the hold counted")
	}
	if a.admit(testTCPConn("203.0.113.2"), time.Now()) == nil || !heldConn.closed.Load() {
		t.Fatal("a released connection is still exempt")
	}
}

// testConn is an accepted TCP connection for admission tests.
type testConn struct {
	net.Conn
	remote net.Addr
	closed atomic.Bool
}

func testTCPConn(ip string) *testConn {
	return &testConn{remote: net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 1))}
}

func (c *testConn) RemoteAddr() net.Addr { return c.remote }

func (c *testConn) Close() error {
	c.closed.Store(true)
	return nil
}

// The TCP port's admission (regression for the pre-auth lockout): at a
// per-IP, per-network or total limit a newcomer evicts the oldest idle
// connection in the way that never carried an authorized stream; another
// address's connection only once it is old enough (PROBE-D: an address's own
// may go at any age); authorized connections are never evicted.
func TestTCPAdmission(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newTCPAdmission(12, 2) // At most 8 unauthorized per network.
	if a.perPrefix != 8 || newDecoyAdmission().perPrefix != 128 {
		t.Fatalf("per-network limit %d", a.perPrefix)
	}
	start := time.Now().Add(-time.Minute)
	type admitted struct {
		conn *testConn
		slot *tcpSlot
	}
	var all []admitted
	admit := func(ip string, at time.Time) admitted {
		t.Helper()
		conn := testTCPConn(ip)
		entry := admitted{conn, a.admit(conn, at)}
		if entry.slot != nil {
			all = append(all, entry)
		}
		return entry
	}
	// Per IP: the third connection of 192.0.2.1 evicts the address's oldest
	// idle one, the second, though it is younger than preAuthEvictAfter; the
	// first is busy.
	first, second := admit("192.0.2.1", start), admit("192.0.2.1", time.Now())
	first.slot.active.Add(1)
	third := admit("192.0.2.1", time.Now())
	if third.slot == nil || first.conn.closed.Load() || !second.conn.closed.Load() {
		t.Fatal("per-IP eviction")
	}
	// The address's own connections in the way, one young and idle, one old
	// and busy: the idle one goes rather than the newcomer being refused.
	if admit("192.0.2.1", time.Now()).slot == nil || !third.conn.closed.Load() || first.conn.closed.Load() {
		t.Fatal("a newcomer was refused, or the busy connection evicted, while its own address held an idle one")
	}
	// Per network: 192.0.2.0/24 holds 8 unauthorized connections; the oldest
	// idle one among them makes room, not one of another network.
	elsewhere := admit("198.51.100.1", start)
	var network []admitted
	for i := range 3 {
		network = append(network, admit(fmt.Sprintf("192.0.2.%d", 2+i), start.Add(time.Duration(i)*time.Second)))
		network = append(network, admit(fmt.Sprintf("192.0.2.%d", 2+i), start.Add(time.Duration(i)*time.Second)))
	}
	network[0].slot.active.Add(1) // The oldest is busy: the next oldest goes.
	if admit("192.0.2.9", time.Now()).slot == nil || elsewhere.conn.closed.Load() ||
		network[0].conn.closed.Load() || !network[1].conn.closed.Load() {
		t.Fatal("per-network eviction")
	}
	// An authorized connection no longer counts in its network and is never
	// evicted.
	if !network[0].slot.authorize() {
		t.Fatal("authorize failed")
	}
	a.mu.Lock()
	if a.count != 9 || a.preAuth[netip.MustParseAddr("192.0.2.0")] != 7 {
		t.Fatalf("count %d, network %d", a.count, a.preAuth[netip.MustParseAddr("192.0.2.0")])
	}
	a.mu.Unlock()
	// Total: 12 connections; newcomers from new networks evict the five
	// old unauthorized ones, oldest first, never the authorized one.
	admit("203.0.113.1", time.Now())
	admit("203.0.113.2", time.Now())
	admit("203.0.113.3", time.Now())
	for i := range 5 {
		if admit(fmt.Sprintf("10.0.%d.1", i), time.Now()).slot == nil {
			t.Fatalf("newcomer %d refused at the total", i)
		}
		if i == 0 && !elsewhere.conn.closed.Load() {
			t.Fatal("the oldest connection was not evicted first")
		}
	}
	// 192.0.2.1's first connection (busy, but old and unauthorized) is the last evictable one.
	if admit("10.0.9.1", time.Now()).slot == nil || !first.conn.closed.Load() || network[0].conn.closed.Load() {
		t.Fatal("at the total, the last old unauthorized connection was not evicted (or the authorized one was)")
	}
	if admit("10.0.9.2", time.Now()).slot != nil || network[0].conn.closed.Load() {
		t.Fatal("an authorized or young connection was evicted")
	}
	// An evicted connection cannot be authorized.
	if network[1].slot.authorize() {
		t.Fatal("an evicted connection was authorized")
	}
	// Release returns every count.
	for _, entry := range all {
		entry.slot.release()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.count != 0 || len(a.perBucket) != 0 || len(a.preAuth) != 0 || len(a.slots) != 0 {
		t.Fatalf("not released: count %d, buckets %d, networks %d, slots %d", a.count, len(a.perBucket), len(a.preAuth), len(a.slots))
	}
}
