package cuventransport

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func tcpSetTakeoverTimers(t *testing.T, delay, window, suspension time.Duration) {
	t.Helper()
	oldDelay, oldWindow, oldSuspension := takeoverDelay, takeoverWindow, takeoverSuspension
	takeoverDelay, takeoverWindow, takeoverSuspension = delay, window, suspension
	t.Cleanup(func() { takeoverDelay, takeoverWindow, takeoverSuspension = oldDelay, oldWindow, oldSuspension })
}

// tcpLease is a session as the registry sees it.
type tcpLease struct {
	release func()
	ended   atomic.Bool
}

func tcpClaim(r *leaseRegistry, id leaseID) *tcpLease {
	l := &tcpLease{}
	l.release = r.claim(id, func() { l.ended.Store(true) })
	return l
}

// tcpEnded waits briefly for the takeover timers and returns which leases
// ended.
func tcpEnded(leases ...*tcpLease) []bool {
	time.Sleep(100 * time.Millisecond)
	ended := make([]bool, len(leases))
	for i, l := range leases {
		ended[i] = l.ended.Load()
	}
	return ended
}

func TestLeaseRegistryTakeover(t *testing.T) {
	tcpSetTakeoverTimers(t, 20*time.Millisecond, time.Minute, 10*time.Minute)
	r := newLeaseRegistry(8)
	sid1, sid2 := [SessionIDSize]byte{1}, [SessionIDSize]byte{2}
	first := tcpClaim(r, leaseID{key: 0, sid: sid1})
	otherSID := tcpClaim(r, leaseID{key: 0, sid: sid2})
	otherKey := tcpClaim(r, leaseID{key: 1, sid: sid1})
	second := tcpClaim(r, leaseID{key: 0, sid: sid1})
	if got := tcpEnded(first, otherSID, otherKey, second); !got[0] || got[1] || got[2] || got[3] {
		t.Fatalf("ended %v, want only the session taken over", got)
	}
	// A released lease is not taken over.
	second.release()
	third := tcpClaim(r, leaseID{key: 0, sid: sid1})
	if got := tcpEnded(third); got[0] {
		t.Fatal("new session ended")
	}
	r.mu.Lock()
	count := r.count
	r.mu.Unlock()
	if count != 3 {
		t.Fatalf("registry holds %d leases, want 3", count)
	}
	// Old clients send no session ID and take nothing over.
	hub := &relayHub{leases: r}
	release := hub.claim(&keyEntry{}, ClientFeatures{}, true, func() { t.Error("zero session ID registered") })
	release()
	hub.claim(&keyEntry{}, ClientFeatures{SessionID: sid1}, false, func() {})()
	if got := tcpEnded(third); got[0] {
		t.Fatal("a request without a valid header took a session over")
	}
	// The registry holds at most MaxPeers leases.
	small := newLeaseRegistry(1)
	tcpClaim(small, leaseID{sid: sid1})
	tcpClaim(small, leaseID{sid: sid2})
	if small.count != 1 {
		t.Fatalf("registry of one holds %d leases", small.count)
	}
}

// More than three takeovers within the window suspend takeover for the key
// and session ID, so two devices sharing one configuration coexist.
func TestLeaseRegistryDamper(t *testing.T) {
	tcpSetTakeoverTimers(t, 10*time.Millisecond, time.Minute, 10*time.Minute)
	r := newLeaseRegistry(8)
	now := time.Unix(1_000_000, 0)
	r.now = func() time.Time { return now }
	id := leaseID{key: 2, sid: [SessionIDSize]byte{9}}
	previous := tcpClaim(r, id)
	for i := range 4 {
		now = now.Add(5 * time.Second)
		next := tcpClaim(r, id)
		if got := tcpEnded(previous, next); !got[0] || got[1] {
			t.Fatalf("takeover %d: ended %v", i+1, got)
		}
		previous = next
	}
	now = now.Add(5 * time.Second)
	coexisting := tcpClaim(r, id)
	if got := tcpEnded(previous, coexisting); got[0] || got[1] {
		t.Fatalf("takeover not suspended after four in a minute: ended %v", got)
	}
	// Once the suspension ends, a new session takes both over.
	now = now.Add(takeoverSuspension)
	last := tcpClaim(r, id)
	if got := tcpEnded(previous, coexisting, last); !got[0] || !got[1] || got[2] {
		t.Fatalf("after the suspension: ended %v", got)
	}
	// Takeovers spread over more than the window never suspend.
	other := leaseID{key: 3, sid: [SessionIDSize]byte{9}}
	previous = tcpClaim(r, other)
	for i := range 6 {
		now = now.Add(30 * time.Second)
		next := tcpClaim(r, other)
		if got := tcpEnded(previous); !got[0] {
			t.Fatalf("slow takeover %d not performed", i+1)
		}
		previous = next
	}
}

// The takeover history is bounded per relay key (regression): a key's
// holder who uses up its key's share cannot switch off the damper of another
// key, and a takeover that cannot be recorded does not happen.
func TestLeaseRegistryDamperCapPerKey(t *testing.T) {
	r := newLeaseRegistry(2) // Eight dampers per key.
	// Key 0's holder takes over eight session IDs.
	for i := range maxDampersPerPeer * 2 {
		id := leaseID{key: 0, sid: [SessionIDSize]byte{byte(i + 1)}}
		release := r.claim(id, func() {})
		r.claim(id, func() {})()
		release()
	}
	// A ninth session ID of key 0 takes nothing over.
	ninth := leaseID{key: 0, sid: [SessionIDSize]byte{9}}
	release1 := r.claim(ninth, func() {})
	release2 := r.claim(ninth, func() {})
	if got := len(r.leases[ninth]); got != 2 {
		t.Fatalf("an unrecorded takeover was performed: %d leases", got)
	}
	release1()
	release2()
	// Two devices of key 1 sharing one configuration take each other over
	// four times, then coexist.
	victim := leaseID{key: 1, sid: [SessionIDSize]byte{0xee}}
	r.claim(victim, func() {})
	takeovers := 0
	for range 20 {
		before := len(r.leases[victim])
		r.claim(victim, func() {})
		if before > 0 && len(r.leases[victim]) == 1 {
			takeovers++
		}
	}
	if takeovers != takeoverLimit+1 || !r.suspendedLocked(victim, r.now()) {
		t.Fatalf("%d takeovers, suspended %v; want %d and suspended", takeovers, r.suspendedLocked(victim, r.now()), takeoverLimit+1)
	}
	if r.keyDampers[0] != maxDampersPerPeer*2 || r.keyDampers[1] != 1 || len(r.dampers) != maxDampersPerPeer*2+1 {
		t.Fatalf("dampers per key %v, %d in all", r.keyDampers, len(r.dampers))
	}
	// Pruning returns the counts.
	r.now = func() time.Time { return time.Now().Add(takeoverSuspension) }
	r.pruneDampersLocked(r.now())
	if len(r.keyDampers) != 0 || len(r.dampers) != 0 {
		t.Fatalf("after pruning: dampers per key %v, %d in all", r.keyDampers, len(r.dampers))
	}
}

// End to end: a second carrier with the same session ID closes the first
// about takeoverDelay later, on either carrier, and frees its slot.
func TestTCPCarrierTakeover(t *testing.T) {
	const delay = 300 * time.Millisecond
	tcpSetTakeoverTimers(t, delay, time.Minute, 10*time.Minute)
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	sid := ClientFeatures{SessionID: [SessionIDSize]byte{1, 2, 3}}.Header()
	otherSID := ClientFeatures{SessionID: [SessionIDSize]byte{4}}.Header()

	// Different session IDs and old clients coexist.
	a := f.dialTCP(t).open(t, key, sid)
	b := f.dialTCP(t).open(t, key, otherSID)
	c := f.dialTCP(t).open(t, key, "")
	if a.ended(2*delay) || b.ended(0) || c.ended(0) {
		t.Fatal("sessions with different session IDs took each other over")
	}
	// HTTP/3 with the same session ID takes over the TCP session.
	client := newH3Client(t, f.h3().mustDial(t))
	stream, _ := tcpConnectUDP(t, client, key, sid)
	start := time.Now()
	if !a.ended(5 * delay) {
		t.Fatal("TCP session not taken over")
	}
	if elapsed := time.Since(start); elapsed < delay*2/3 {
		t.Fatalf("taken over after %v, want about %v", elapsed, delay)
	}
	if waitSlots(f.relay.hub, 3) != 3 {
		t.Fatal("slot of the session taken over not freed")
	}
	// And a TCP session takes over the HTTP/3 one.
	d := f.dialTCP(t).open(t, key, sid)
	select {
	case <-client.conn.Context().Done():
	case <-time.After(5 * delay):
		t.Fatal("HTTP/3 session not taken over")
	}
	if err, ok := context.Cause(client.conn.Context()).(*quic.ApplicationError); !ok || err.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) {
		t.Fatalf("HTTP/3 session closed with %v", context.Cause(client.conn.Context()))
	}
	_ = stream
	d.exchangeProbe(t)
	b.exchangeProbe(t)
	c.exchangeProbe(t)
}

// A client that migrates to another address keeps forwarding, and its
// admission count moves to the new address (T R1, R2).
func TestHTTPS3MigrationMovesAdmission(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	moved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: 8}
	movedTransport := &quic.Transport{Conn: moved, ConnectionIDLength: 8}
	t.Cleanup(func() { transport.Close(); movedTransport.Close(); socket.Close(); moved.Close() })
	conn, err := transport.Dial(t.Context(), f.udp, f.cert.client(http3.NextProtoH3), &quic.Config{
		EnableDatagrams: true, KeepAlivePeriod: 500 * time.Millisecond, MaxIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	stream, codec := authorize(t, newH3Client(t, conn), key)
	send := func(value byte) {
		t.Helper()
		if err := SendConnectUDP(stream, encode(t, codec, Data, wireGuardData(value))); err != nil {
			t.Fatal(err)
		}
		if packet := readPacket(t, f.upstream); !bytes.Equal(packet, wireGuardData(value)) {
			t.Fatal("relay forwarded different data")
		}
	}
	send(1)
	// Authorized connections are not counted per address (PROBE-D, CGNAT): the slot's address moves.
	admitted := func(ip string) int {
		f.relay.admission.mu.Lock()
		defer f.relay.admission.mu.Unlock()
		n := 0
		for slot := range f.relay.admission.slots {
			if slot.authorized && slot.bucket == netip.MustParseAddr(ip) {
				n++
			}
		}
		return n
	}
	if admitted("127.0.0.1") != 1 || admitted("127.0.0.2") != 0 {
		t.Fatal("admission before the migration is wrong")
	}
	path, err := conn.AddPath(movedTransport)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := path.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if err := path.Switch(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(migrationCheckInterval + 100*time.Millisecond)
	send(2)
	for deadline := time.Now().Add(3 * time.Second); admitted("127.0.0.2") != 1; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("admission did not move: 127.0.0.1 %d, 127.0.0.2 %d", admitted("127.0.0.1"), admitted("127.0.0.2"))
		}
		send(3)
	}
	if admitted("127.0.0.1") != 0 {
		t.Fatal("admission count left behind on the old address")
	}
	exchangeProbe(t, stream, codec)
}
