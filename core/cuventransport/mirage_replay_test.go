package cuventransport

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/mirage"
)

func TestTokenCacheOneShot(t *testing.T) {
	c := newTokenCache()
	now := time.Unix(1_800_000_000, 0)
	a, b := bytes.Repeat([]byte{1}, mirage.RandomSize), bytes.Repeat([]byte{2}, mirage.RandomSize)
	if !c.first(a, now) || !c.first(b, now) {
		t.Fatal("a fresh token was refused")
	}
	if c.first(a, now.Add(time.Second)) || c.first(b, now.Add(tokenLifetime-time.Second)) {
		t.Fatal("a replay within the token's lifetime passed")
	}
	// After the lifetime the token no longer verifies anyway; the entry is gone.
	if !c.first(a, now.Add(tokenLifetime+time.Second)) {
		t.Fatal("an expired entry still refused")
	}
	if c.first(a[:5], now) {
		t.Fatal("a short random passed")
	}
}

// TestTokenCacheBounded: at capacity the oldest entry gives way and the cache never grows past tokenCacheSize.
func TestTokenCacheBounded(t *testing.T) {
	c := newTokenCache()
	now := time.Unix(1_800_000_000, 0)
	random := func(i int) []byte {
		r := make([]byte, mirage.RandomSize)
		binary.BigEndian.PutUint64(r, uint64(i))
		return r
	}
	for i := range tokenCacheSize + 10 {
		if !c.first(random(i), now) {
			t.Fatalf("token %d refused", i)
		}
	}
	if len(c.seen) != tokenCacheSize || c.size != tokenCacheSize {
		t.Fatalf("%d entries, size %d", len(c.seen), c.size)
	}
	if !c.first(random(0), now) || c.first(random(tokenCacheSize+9), now) {
		t.Fatal("the oldest entry was not the one that gave way")
	}
}

// TestMirageReplayGoesToTheOrigin: on shape T's twin address a device's hello reaches the relay; the same hello
// replayed on a new connection is spliced to the origin like a hello without a token (DESIGN19 PROBE-A).
func TestMirageReplayGoesToTheOrigin(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	var spliced atomic.Int32
	origin := scriptedOrigin(t, cert, countSpliced(&spliced))
	twin := twinOptions(t, cert, origin, cert.roots)
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Twin: twin})
	addr := twin.Listener.Addr().String()

	device := mirageDial(t, addr, f.cert, key)
	if status := mirageCarrier(t, device, key); status != http.StatusOK {
		t.Fatalf("the device got HTTP %d", status)
	}
	if spliced.Load() != 0 {
		t.Fatal("the device's connection was spliced")
	}
	hello := device.HandshakeState.Hello.Raw
	record := append([]byte{22, 3, 1, byte(len(hello) >> 8), byte(len(hello))}, hello...)
	replay, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	replay.Write(record)
	deadline := time.Now().Add(3 * time.Second)
	for spliced.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if spliced.Load() != 1 {
		t.Fatal("a replayed token reached the relay, not the origin")
	}
}

// replayHello sends hello, a ClientHello handshake message, as one TLS record on a new connection to addr.
func replayHello(t *testing.T, addr string, hello []byte) {
	t.Helper()
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.Write(append([]byte{22, 3, 1, byte(len(hello) >> 8), byte(len(hello))}, hello...))
}

// TestMirageReplayAcrossAddresses: one relay has one token cache, so a hello captured on one of its addresses is a
// replay on the other (DESIGN19 PROBE-A's second-address replay), in both directions.
func TestMirageReplayAcrossAddresses(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	var spliced atomic.Int32
	origin := scriptedOrigin(t, cert, countSpliced(&spliced))
	twin := twinOptions(t, cert, origin, cert.roots)
	counters := &RelayCounters{}
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Twin: twin, Mirage: MirageStrict, Counters: counters})
	wait := func(what string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatalf("%s (counters %v, spliced %d)", what, counters.Snapshot(), spliced.Load())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// Captured on the twin address, replayed on the main TCP port: a replay there (to the decoy-only server).
	device := mirageDial(t, twin.Listener.Addr().String(), f.cert, key)
	if status := mirageCarrier(t, device, key); status != http.StatusOK {
		t.Fatalf("device on the twin address: HTTP %d", status)
	}
	replayHello(t, f.tcp, device.HandshakeState.Hello.Raw)
	wait("a twin hello replayed on the main port was not a replay", func() bool { return counters.MirageReplays.Load() == 1 })

	// Captured on the main TCP port, replayed on the twin address: spliced to the origin.
	device = mirageDial(t, f.tcp, f.cert, key)
	if status := mirageCarrier(t, device, key); status != http.StatusOK {
		t.Fatalf("device on the main port: HTTP %d", status)
	}
	before := spliced.Load()
	replayHello(t, twin.Listener.Addr().String(), device.HandshakeState.Hello.Raw)
	wait("a main-port hello replayed on the twin address did not reach the origin", func() bool {
		return spliced.Load() == before+1 && counters.MirageReplays.Load() == 2
	})
}

// TestTokenCacheWallClock: the cache runs on the same wall clock as the tokens. A backward wall-clock step keeps a
// seen hello refused; the router stores entries without a monotonic reading.
func TestTokenCacheWallClock(t *testing.T) {
	c := newTokenCache()
	random := bytes.Repeat([]byte{9}, mirage.RandomSize)
	t0 := time.Now().Round(0)
	if !c.first(random, t0) {
		t.Fatal("refused at first sight")
	}
	if c.first(random, t0.Add(-30*time.Second)) {
		t.Fatal("a replay after a backward clock step passed")
	}
	if !c.first(random, t0.Add(tokenLifetime)) {
		t.Fatal("refused after its lifetime")
	}

	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict})
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("the device got HTTP %d", status)
	}
	f.relay.tokens.mu.Lock()
	defer f.relay.tokens.mu.Unlock()
	if len(f.relay.tokens.seen) != 1 {
		t.Fatalf("%d entries", len(f.relay.tokens.seen))
	}
	for _, at := range f.relay.tokens.seen {
		if strings.Contains(at.String(), "m=") {
			t.Fatalf("an entry keeps a monotonic reading: %v", at)
		}
	}
}
