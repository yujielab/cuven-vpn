package cuventransport

import (
	"context"
	"crypto/tls"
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

// A connection the relay does not serve over QUIC is never refused a hold.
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
	if response, body := get(t, client, http.MethodGet, "/other"); response.StatusCode != http.StatusNotFound || body != "" {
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
		if !slot.serve(nil, time.Now().Add(-age), func() { evicted[slot] = true }) {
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
	// The budget is full: the newcomer evicts the oldest connection that is
	// not held.
	if admit("203.0.113.1") == nil || evicted[held] || !evicted[sameBucket] {
		t.Fatal("eviction took the held connection")
	}
	release()
	release()
	a.mu.Lock()
	heldTotal, heldBuckets := a.heldTotal, len(a.held)
	a.mu.Unlock()
	if heldTotal != 0 || heldBuckets != 0 {
		t.Fatal("release left the hold counted")
	}
	if admit("203.0.113.2") == nil || !evicted[held] {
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
	heldTotal = big.heldTotal
	big.mu.Unlock()
	if heldTotal != 0 {
		t.Fatalf("%d holds outlived their maximum", heldTotal)
	}
	if _, ok := slots[8].hold(time.Now(), time.Hour); !ok {
		t.Fatal("hold refused after the others ended")
	}
	if slots[8].heldUntil.Sub(time.Now()) > maxHoldDuration {
		t.Fatal("a hold exceeds ten seconds")
	}
	cancel()
	waitAdmissionEmpty(t, a)
	waitAdmissionEmpty(t, big)
}
