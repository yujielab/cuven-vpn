package cuventransport

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// installerConfig is the relay's configuration as the one-click installer runs it (README: -max-peers 512
// -max-peers-per-ip 16 -max-sessions-per-key 4; cmd/cuven-wg-relay passes -max-peers-per-ip as MaxConnectionsPerIP),
// with keys distinct devices hold.
func installerConfig(keys int) (RelayConfig, HTTPS3Options) {
	ring := make([][]byte, keys)
	for i := range ring {
		ring[i] = ringKey(i)
	}
	return RelayConfig{Key: ring[0], Keys: ring[1:], MaxPeers: 512, MaxPeersPerIP: 16, MaxSessionsPerKey: 4},
		HTTPS3Options{MaxConnectionsPerIP: 16}
}

// TestCGNATDevices (PROBE-D, the lead's CGNAT decision): 70 devices with distinct keys behind one address all
// connect, over HTTP/3 and over the TCP carrier, at the installer's settings: authorized carriers are not limited
// per address, only by the totals and the per-key session cap. A single key still cannot exceed its session cap.
func TestCGNATDevices(t *testing.T) {
	const devices = 70 // above the TCP per-address limit (64) and -max-peers-per-ip (16)
	cfg, opts := installerConfig(devices)
	f := tcpStartRelay(t, cfg, opts)
	for i := range devices {
		client := newH3Client(t, f.h3().mustDial(t))
		stream, codec := authorize(t, client, ringKey(i))
		exchangeProbe(t, stream, codec)
		f.dialTCP(t).open(t, ringKey(i), "").exchangeProbe(t)
	}
	// Key 0 holds two sessions (HTTP/3 and TCP); three more take it past its cap of 4, so its oldest ends
	// (TestMaxSessionsPerKey checks which).
	for range 3 {
		client := newH3Client(t, f.h3().mustDial(t))
		stream, codec := authorize(t, client, ringKey(0))
		exchangeProbe(t, stream, codec)
	}
	entry := f.relay.hub.ring.lookupH3(ConnectUDPPathForKey(ringKey(0)))
	entry.mu.Lock()
	sessions := len(entry.sessions)
	entry.mu.Unlock()
	if sessions > cfg.MaxSessionsPerKey {
		t.Fatalf("key 0 holds %d sessions, over its cap of %d", sessions, cfg.MaxSessionsPerKey)
	}
}

// TestSingleAddressBounds (PROBE-D gate, DoS): validated unauthorized connections from one address never exceed its
// share (a quarter of the unauthorized room, or MaxConnectionsPerIP if smaller), whatever their age; a newcomer over
// it takes the place of the address's own oldest and never another address's connection; one address alone never
// triggers Retry, and its flood does not keep an authorized carrier of another address out.
func TestSingleAddressBounds(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(512+preAuthBudget, 16)
	if a.perIP != 16 || newHTTPS3Admission(64+preAuthBudget, 0).perIP != 9 || newHTTPS3Admission(64+preAuthBudget, 1000).perIP != 9 {
		t.Fatalf("share %d", a.perIP)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted := map[*https3Slot]bool{}
	admit := func(ip net.IP, verified bool) *https3Slot {
		t.Helper()
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		slot := slotCtx.Value(https3SlotKey{}).(*https3Slot)
		if verified && !slot.serve(nil, time.Now(), func() { evicted[slot] = true }, true) {
			return nil
		}
		return slot
	}
	// Other addresses' connections, old enough to be evicted: an eviction at the prober's per-address limit must
	// still stay within the prober's address (a makeRoomLocked that evicted across addresses fails here).
	var others []*https3Slot
	for i := range 4 {
		o := admit(net.IPv4(198, 51, 100, byte(1+i)), false)
		if o == nil || !o.serve(nil, time.Now().Add(-time.Minute), func() { evicted[o] = true }, true) {
			t.Fatal("another address's connection refused")
		}
		others = append(others, o)
	}
	prober := net.IPv4(203, 0, 113, 7)
	for i := range 200 {
		if a.requireRetry(&net.UDPAddr{IP: prober, Port: 1}) {
			t.Fatalf("connection %d from one address met Retry", i)
		}
		if admit(prober, true) == nil {
			t.Fatalf("connection %d from one address was refused", i)
		}
		a.mu.Lock()
		held := a.validated[netip.AddrFrom4([4]byte{203, 0, 113, 7})]
		a.mu.Unlock()
		if held > a.perIP {
			t.Fatalf("one address holds %d unauthorized connections, over its share %d", held, a.perIP)
		}
	}
	for _, o := range others {
		if evicted[o] {
			t.Fatal("one address's connections evicted another address's")
		}
	}
	carrier := admit(net.IPv4(192, 0, 2, 1), true)
	if carrier == nil || !carrier.authorize() {
		t.Fatal("an authorized carrier of another address was kept out by one address's flood")
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// TestShareAndBurstBelowRetry (PROBE-D gate, the review's M1): one address holding its whole share and as many
// handshakes in flight does not trigger Retry for another address, at every -max-peers, while the relay has room
// for carriers.
func TestShareAndBurstBelowRetry(t *testing.T) {
	for _, maxPeers := range []int{1, 64, 128, 256, 512, 1024} {
		a := newHTTPS3Admission(maxPeers+preAuthBudget, 0)
		ctx, cancel := context.WithCancel(t.Context())
		prober := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 1}
		for range a.perIP {
			slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: prober, AddrVerified: true})
			if err != nil {
				t.Fatalf("max-peers %d: a validated connection within the share refused", maxPeers)
			}
			slotCtx.Value(https3SlotKey{}).(*https3Slot).serve(nil, time.Now(), func() {}, true)
		}
		for range a.perIP {
			if _, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: prober}); err != nil {
				t.Fatalf("max-peers %d: a handshake in flight within the share refused", maxPeers)
			}
		}
		if a.requireRetry(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1}) {
			t.Fatalf("max-peers %d (room %d, share %d): one address's share and its burst triggered Retry for others",
				maxPeers, a.preAuthCap, a.perIP)
		}
		cancel()
		waitAdmissionEmpty(t, a)
	}
}

// TestManyAddressFlood (PROBE-D gate, DoS): unauthorized connections from many addresses engage Retry at half the
// unauthorized room, and stay within today's bounds (the unauthorized room and the budget); authorized carriers keep
// their room.
func TestManyAddressFlood(t *testing.T) {
	setPreAuthEvictAfter(t, 0)
	a := newHTTPS3Admission(512+preAuthBudget, 16)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	admit := func(ip net.IP, verified bool) *https3Slot {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		slot := slotCtx.Value(https3SlotKey{}).(*https3Slot)
		if verified && !slot.serve(nil, time.Now(), func() {}, true) {
			return nil
		}
		return slot
	}
	newcomer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 200), Port: 1}
	retryAt := -1
	for i := range 2000 {
		ip := net.IPv4(10, byte(i>>16), byte(i>>8), byte(i))
		if retryAt < 0 && a.requireRetry(newcomer) {
			retryAt = i
		}
		admit(ip, i%3 != 0) // a third unvalidated, as spoofed Initials would be
		// Bounds: the served unauthorized within the room, everything within the room (or the budget) plus the
		// overflow of validated newcomers admitted beyond a full room.
		a.mu.Lock()
		unauthorized, total := a.unauthorizedLocked(), a.total
		a.mu.Unlock()
		if unauthorized > a.preAuthCap+a.overflowCap || total > a.budget+a.overflowCap {
			t.Fatalf("after %d: %d unauthorized (room %d, overflow %d), %d in all (budget %d)",
				i, unauthorized, a.preAuthCap, a.overflowCap, total, a.budget)
		}
	}
	if retryAt != a.preAuthCap/2 {
		t.Fatalf("Retry engaged at %d unauthorized connections, want half the room, %d", retryAt, a.preAuthCap/2)
	}
	for i := range 100 {
		carrier := admit(net.IPv4(172, 16, byte(i>>8), byte(i)), true)
		if carrier == nil || !carrier.authorize() {
			t.Fatalf("authorized carrier %d kept out by the flood", i)
		}
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// TestUnfinishedHandshakes (the lead's PROBE-D review, MAJOR): token-validated Initials that never finish their
// handshake (AddrVerified slots that are never served) count as unfinished handshakes, not as served connections:
// (a) they never evict a served connection of their address; (b) they never keep the address's unvalidated
// handshakes out, and once accepted and stalled for preAuthEvictAfter a validated newcomer of the address closes one;
// (c) filling the whole room with them does not lock other addresses out once they can be closed; (d) a validated
// Initial (what a replayed early flight is) evicts nothing while the room is not full.
func TestUnfinishedHandshakes(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(64+preAuthBudget, 16) // room 40, share 9
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted, aborted := map[*https3Slot]bool{}, map[*https3Slot]bool{}
	admit := func(ip net.IP, verified bool) *https3Slot {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	serve := func(slot *https3Slot, age time.Duration) bool {
		return slot != nil && slot.serve(nil, time.Now().Add(-age), func() { evicted[slot] = true }, true)
	}
	// accepted marks a slot as HTTP/3 accepts it at 0.5-RTT (admission.serve gives it an abort), started age ago.
	accepted := func(slot *https3Slot, age time.Duration) {
		a.mu.Lock()
		slot.abort = func() { aborted[slot] = true }
		slot.started = time.Now().Add(-age)
		a.mu.Unlock()
	}
	victim := net.IPv4(192, 0, 2, 1)

	// (a) V's served neighbour, then a share of token Initials from V that never finish.
	neighbour := admit(victim, false)
	if !serve(neighbour, time.Minute) {
		t.Fatal("V's connection refused")
	}
	var phantoms []*https3Slot
	for range a.perIP {
		phantom := admit(victim, true)
		if phantom == nil {
			t.Fatal("a token Initial within the share refused")
		}
		phantoms = append(phantoms, phantom)
	}
	if admit(victim, true) != nil || evicted[neighbour] {
		t.Fatal("(a) a token Initial over the share was admitted or evicted V's served connection")
	}
	// (b) V's unvalidated handshakes are counted apart: a new device without a token gets in and is served.
	device := admit(victim, false)
	if device == nil || !serve(device, 0) || evicted[neighbour] {
		t.Fatal("(b) phantom token Initials kept V's device out, or its service evicted V's other connection")
	}
	// Once accepted and stalled, a validated newcomer of V closes the oldest phantom.
	accepted(phantoms[0], stalledHandshakeAfter+time.Second)
	accepted(phantoms[1], stalledHandshakeAfter+2*time.Second)
	if admit(victim, true) == nil || !aborted[phantoms[1]] || aborted[phantoms[0]] {
		t.Fatal("(b) a validated newcomer did not close V's oldest stalled handshake")
	}
	// A live (young) accepted handshake is never closed.
	accepted(phantoms[0], 0)
	accepted(phantoms[2], 0)
	for _, p := range phantoms[3:] {
		accepted(p, 0)
	}
	if admit(victim, true) != nil || aborted[phantoms[0]] || aborted[phantoms[2]] {
		t.Fatal("(d) a validated Initial closed a live handshake")
	}
	cancel()
	waitAdmissionEmpty(t, a)

	// (c) Six addresses fill the whole room with unfinished token handshakes; another address's carrier gets in once
	// they are accepted and stalled.
	a = newHTTPS3Admission(64+preAuthBudget, 16)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	var room []*https3Slot
	for i := 0; ; i++ {
		slot := admit(net.IPv4(203, 0, byte(i/a.perIP), byte(1+i%a.perIP)), true) // spread over /24s and addresses
		if slot == nil {
			break
		}
		room = append(room, slot)
	}
	carrier := net.IPv4(198, 51, 100, 7)
	if len(room) < a.preAuthCap || admit(carrier, true) != nil {
		t.Fatalf("(c) %d unfinished handshakes, room %d; a carrier was admitted into a full room with nothing to close",
			len(room), a.preAuthCap)
	}
	for _, slot := range room {
		accepted(slot, stalledHandshakeAfter+time.Second)
	}
	if c := admit(carrier, true); c == nil || !serve(c, 0) || !c.authorize() {
		t.Fatal("(c) the room's stalled handshakes kept a carrier out")
	}
	cancel()
	waitAdmissionEmpty(t, a)

	// Spoofed Initials (unvalidated) filling V's share never keep V's validated handshake out.
	a = newHTTPS3Admission(64+preAuthBudget, 16)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	for range a.perIP {
		if admit(victim, false) == nil {
			t.Fatal("a spoofed Initial within the share refused")
		}
	}
	if admit(victim, true) == nil {
		t.Fatal("spoofed Initials kept V's validated handshake out")
	}
	cancel()
	waitAdmissionEmpty(t, a)

	// (d) With room left, a validated Initial (an early flight carries one) evicts no served connection, even at the
	// address's share of served ones.
	a = newHTTPS3Admission(64+preAuthBudget, 16)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	var served []*https3Slot
	for range a.perIP {
		slot := admit(victim, false)
		if !serve(slot, time.Minute) {
			t.Fatal("served connection refused")
		}
		served = append(served, slot)
	}
	if admit(victim, true) == nil {
		t.Fatal("(d) a validated Initial refused")
	}
	for _, s := range served {
		if evicted[s] {
			t.Fatal("(d) a validated Initial evicted a served connection at admission")
		}
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// TestAdmissionRefusesBeforeClosing (the PROBE-D re-review): a newcomer that admission refuses has closed and
// evicted nothing, and admission never evicts a served connection. A token address holding its share of handshakes
// HTTP/3 never accepts (no abort, old) in a room full of evictable served visitors: further token Initials are
// refused or admitted into the overflow, never evicting a visitor; a served slot with an abort set is never closed as
// stalled; a stalled handshake of another address is not closed for an address over its share; at a full room a
// stalled handshake is closed before anything else.
func TestAdmissionRefusesBeforeClosing(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(64+preAuthBudget, 16) // room 40, share 9
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted, aborted := map[*https3Slot]bool{}, map[*https3Slot]bool{}
	admit := func(ip net.IP, verified bool) *https3Slot {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	old := stalledHandshakeAfter + time.Minute
	// The room: 31 served visitors from other addresses, old enough to evict, each with an abort set as in
	// production (admission.serve sets it at 0.5-RTT), so a closeStalled that ignored "validated" would close them.
	var visitors []*https3Slot
	for i := range a.preAuthCap - a.perIP {
		v := admit(net.IPv4(198, 51, byte(i), 1), false)
		if v == nil || !v.serve(nil, time.Now().Add(-old), func() { evicted[v] = true }, true) {
			t.Fatal("visitor refused")
		}
		a.mu.Lock()
		v.abort, v.started = func() { aborted[v] = true }, time.Now().Add(-old)
		a.mu.Unlock()
		visitors = append(visitors, v)
	}
	// A token address's share of handshakes never accepted (no abort), long stalled: they fill the room.
	attacker := net.IPv4(203, 0, 113, 66)
	for range a.perIP {
		p := admit(attacker, true)
		if p == nil {
			t.Fatal("token Initial within the share refused")
		}
		a.mu.Lock()
		p.started = time.Now().Add(-old)
		a.mu.Unlock()
	}
	for range 3 * a.overflowCap {
		admit(attacker, true) // over its share: refused (nothing of its own to close)
	}
	other := net.IPv4(203, 0, 114, 1)
	for range 3 * a.overflowCap {
		admit(other, true) // a full room: into the overflow, then refused
	}
	for _, v := range visitors {
		if evicted[v] || aborted[v] {
			t.Fatal("admission evicted or closed a served visitor")
		}
	}
	a.mu.Lock()
	overflow := a.overflow
	a.mu.Unlock()
	if overflow > a.overflowCap {
		t.Fatalf("overflow %d over its cap %d", overflow, a.overflowCap)
	}
	cancel()
	waitAdmissionEmpty(t, a)

	// Own-address match and order: V over its share; another address has a stalled accepted handshake; V's newcomer
	// does not close it. At a full room a stalled handshake goes, and no served connection.
	a = newHTTPS3Admission(64+preAuthBudget, 16)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	victim := net.IPv4(192, 0, 2, 1)
	stranger := admit(net.IPv4(192, 0, 3, 1), true)
	a.mu.Lock()
	stranger.abort, stranger.started = func() { aborted[stranger] = true }, time.Now().Add(-old)
	a.mu.Unlock()
	for range a.perIP {
		if p := admit(victim, true); p == nil {
			t.Fatal("V refused within its share")
		}
	}
	if admit(victim, true) != nil || aborted[stranger] {
		t.Fatal("an address over its share closed another address's handshake")
	}
	var served []*https3Slot
	for i := 0; ; i++ {
		v := admit(net.IPv4(198, 51, byte(i), 2), false)
		if v == nil {
			break
		}
		if !v.serve(nil, time.Now().Add(-old), func() { evicted[v] = true }, true) {
			t.Fatal("visitor refused")
		}
		served = append(served, v)
	}
	if admit(net.IPv4(198, 18, 0, 1), true) == nil || !aborted[stranger] {
		t.Fatal("at a full room the stalled handshake was not closed first")
	}
	for _, v := range served {
		if evicted[v] {
			t.Fatal("at a full room admission evicted a served connection")
		}
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// TestSpoofedHandshakesKeepNoCarrierOut (the lead's PROBE-D review, minor 1): at the installer's settings with
// MaxPeers − 1 carriers, spoofed Initials from many addresses (which cannot answer a Retry, so they create state only
// while requireRetry lets them) leave room for the last carrier, which validates through Retry and is served.
func TestSpoofedHandshakesKeepNoCarrierOut(t *testing.T) {
	a := newHTTPS3Admission(512+preAuthBudget, 16)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	admit := func(ip net.IP, verified bool) *https3Slot {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	for i := range 511 {
		c := admit(net.IPv4(10, 0, byte(i>>8), byte(i)), true)
		if c == nil || !c.serve(nil, time.Now(), func() {}, true) || !c.authorize() {
			t.Fatalf("carrier %d refused", i)
		}
	}
	spoofed := 0
	for i := range 5000 {
		addr := &net.UDPAddr{IP: net.IPv4(172, 16+byte(i>>16), byte(i>>8), byte(i)), Port: 1}
		if a.requireRetry(addr) {
			continue // quic-go answers with a Retry and keeps no state; a spoofer never sees it
		}
		if admit(addr.IP, false) != nil {
			spoofed++
		}
	}
	carrier := net.IPv4(192, 0, 2, 200)
	if !a.requireRetry(&net.UDPAddr{IP: carrier, Port: 1}) {
		t.Fatal("no Retry under the spoofed load")
	}
	c := admit(carrier, true) // after Retry
	if c == nil || !c.serve(nil, time.Now(), func() {}, true) || !c.authorize() {
		t.Fatalf("the last carrier was kept out by %d spoofed handshakes", spoofed)
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// TestSlowHandshakeIsNotStalled (the lead's decision on the stalled threshold): a live handshake on a 600 ms RTT
// path whose first Initial is lost completes well within stalledHandshakeAfter, so validated newcomers never close
// it. Measured end to end through a 300 ms each-way proxy that drops the client's first datagram; then a slot that
// old is checked at admission against newcomers at the address's share and at a full room.
func TestSlowHandshakeIsNotStalled(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{})
	proxy := newLossyDelayProxy(t, f.addr, 300*time.Millisecond, 1)
	transport := &quic.Transport{Conn: localSocket(t)}
	t.Cleanup(func() { transport.Close() })
	start := time.Now()
	dialCtx, dialCancel := context.WithTimeout(t.Context(), 10*time.Second)
	conn, err := transport.Dial(dialCtx, proxy, f.cert.client(http3.NextProtoH3), &quic.Config{EnableDatagrams: true})
	dialCancel()
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	conn.CloseWithError(0, "")
	t.Logf("a 600 ms RTT handshake with its first Initial lost took %v (stalled after %v)", took, stalledHandshakeAfter)
	if took >= stalledHandshakeAfter*3/4 {
		t.Fatalf("the slow handshake took %v, not well within %v", took, stalledHandshakeAfter)
	}

	a := newHTTPS3Admission(64+preAuthBudget, 16)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	admit := func(ip net.IP) *https3Slot {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: true})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	victim := net.IPv4(192, 0, 2, 1)
	closed := false
	slow := admit(victim)
	a.mu.Lock()
	// The lead's estimate for a live handshake on a satellite or congested mobile path is 1.5–3 s; the slot is as
	// old as the slower of that (2.5 s) and the measured one.
	slow.abort, slow.started = func() { closed = true }, time.Now().Add(-max(took, 2500*time.Millisecond))
	a.mu.Unlock()
	for range 3 * a.perIP {
		admit(victim)
	}
	for i := range 3 * a.preAuthCap {
		admit(net.IPv4(198, 51, byte(i), 1))
	}
	if closed {
		t.Fatal("validated newcomers closed a live slow handshake")
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// newLossyDelayProxy is newDelayProxy that also drops the client's first drop datagrams.
func newLossyDelayProxy(t *testing.T, target *net.UDPAddr, delay time.Duration, drop int) *net.UDPAddr {
	t.Helper()
	front, back := localSocket(t), localSocket(t)
	var client atomic.Pointer[net.UDPAddr]
	var dropped atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); front.Close(); back.Close(); wg.Wait() })
	forward := func(from, to *net.UDPConn, destination func() *net.UDPAddr, upstream bool) {
		defer wg.Done()
		buffer := make([]byte, 2048)
		for {
			n, addr, err := from.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			if upstream {
				client.Store(addr)
				if dropped.Add(1) <= int32(drop) {
					continue
				}
			}
			packet := bytes.Clone(buffer[:n])
			time.AfterFunc(delay, func() {
				if ctx.Err() == nil {
					if dst := destination(); dst != nil {
						to.WriteToUDP(packet, dst)
					}
				}
			})
		}
	}
	wg.Add(2)
	go forward(front, back, func() *net.UDPAddr { return target }, true)
	go forward(back, front, client.Load, false)
	return front.LocalAddr().(*net.UDPAddr)
}

// TestTCPPerAddressAdmission (the lead's PROBE-D review, test gaps): the TCP port admits 64 unauthorized connections
// per address; over it a newcomer replaces the address's own oldest, even a young one, and never another address's
// connection, however old; shape T's twin address (newTwinAdmission, guardOwn) keeps an address's own young
// connections, so its newcomer is refused instead.
func TestTCPPerAddressAdmission(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	for _, twin := range []bool{false, true} {
		a := newDecoyAdmission()
		if twin {
			a = newTwinAdmission()
		}
		if a.perIP != 64 || a.perPrefix != 128 || a.total != 512 {
			t.Fatalf("limits %d per address, %d per network, %d in all", a.perIP, a.perPrefix, a.total)
		}
		now := time.Now()
		var others []*testConn
		for i := range 8 {
			c := testTCPConn(fmt.Sprintf("198.51.100.%d", 1+i))
			if a.admit(c, now.Add(-time.Hour)) == nil {
				t.Fatal("another address refused")
			}
			others = append(others, c)
		}
		var own []*testConn
		for i := range 64 {
			c := testTCPConn("203.0.113.7")
			if a.admit(c, now.Add(time.Duration(i)*time.Millisecond)) == nil {
				t.Fatalf("twin %v: a connection within 64 refused", twin)
			}
			own = append(own, c)
		}
		newcomer := a.admit(testTCPConn("203.0.113.7"), now.Add(100*time.Millisecond))
		switch {
		case twin && newcomer != nil:
			t.Fatal("the twin's admission evicted an address's own young connection")
		case !twin && (newcomer == nil || !own[0].closed.Load()):
			t.Fatal("the 65th connection did not replace the address's own oldest")
		}
		for _, o := range others {
			if o.closed.Load() {
				t.Fatalf("twin %v: an address over its limit closed another address's connection", twin)
			}
		}
	}
}

// TestOverflowCostsNoInBudgetHandshake (the second re-review): a handshake admitted within the budget completes
// into its own place while the overflow is full of handshakes HTTP/3 never accepts: it evicts no served visitor and
// is not refused. And a newcomer the full room refuses closes nothing, not even its address's stalled handshake.
func TestOverflowCostsNoInBudgetHandshake(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(64+preAuthBudget, 16) // room 40, share 9, overflow 9
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted, aborted := map[*https3Slot]bool{}, map[*https3Slot]bool{}
	admit := func(ip net.IP, verified bool) *https3Slot {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	old := stalledHandshakeAfter + time.Minute
	// One in-budget handshake in flight, then served visitors (old enough to evict) fill the rest of the room.
	inBudget := admit(net.IPv4(192, 0, 2, 1), true)
	var visitors []*https3Slot
	for i := 0; ; i++ {
		v := admit(net.IPv4(198, 51, byte(i), 1), false)
		if v == nil {
			break
		}
		if !v.serve(nil, time.Now().Add(-old), func() { evicted[v] = true }, true) {
			t.Fatal("visitor refused")
		}
		visitors = append(visitors, v)
	}
	// The overflow fills with handshakes that are never accepted.
	for i := range a.overflowCap {
		if admit(net.IPv4(203, 0, byte(i), 1), true) == nil {
			t.Fatal("overflow refused below its cap")
		}
	}
	if !inBudget.serve(nil, time.Now(), func() {}, true) {
		t.Fatal("the in-budget handshake was refused because of the overflow")
	}
	for _, v := range visitors {
		if evicted[v] {
			t.Fatal("the in-budget handshake evicted a visitor because of the overflow")
		}
	}
	// V over its share with a stalled handshake of its own, in a full room whose overflow is full and with no other
	// stalled handshake: refused, and V's stalled handshake stays.
	victim := net.IPv4(192, 0, 2, 9)
	a.mu.Lock()
	a.verifiedPending[addrBucket(&net.UDPAddr{IP: victim})] = a.perIP - 1 // as if V had a share less one in flight
	a.mu.Unlock()
	mine := &https3Slot{admission: a, bucket: addrBucket(&net.UDPAddr{IP: victim}), verified: true,
		started: time.Now().Add(-old)}
	mine.abort = func() { aborted[mine] = true }
	a.mu.Lock()
	a.slots[mine] = struct{}{}
	a.verifiedPending[mine.bucket]++
	a.total++
	a.mu.Unlock()
	if admit(victim, true) != nil || aborted[mine] {
		t.Fatal("a newcomer refused at a full room closed its address's stalled handshake")
	}
	a.mu.Lock()
	mine.releaseLocked()
	a.verifiedPending[mine.bucket] -= a.perIP - 1
	if a.verifiedPending[mine.bucket] == 0 {
		delete(a.verifiedPending, mine.bucket)
	}
	a.mu.Unlock()
	cancel()
	waitAdmissionEmpty(t, a)
}

// Closing a stalled overflow handshake frees no place within the budget (the reviewer's LOW 5), so: an overflow slot
// that needs a place at serve never takes it from another overflow slot, and a newcomer that closes one at admission
// takes its place in the overflow. The room never holds more than its size outside the overflow.
func TestOverflowNeverPaysWithOverflow(t *testing.T) {
	a := newHTTPS3Admission(64+preAuthBudget, 16)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	admit := func(ip net.IP) *https3Slot {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: true})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	inBudget := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.unauthorizedLocked() - a.overflow // nothing is authorized: the room is preAuthCap
	}
	// Young in-budget handshakes, one per address, fill the room; then two newcomers enter the overflow.
	var overflow []*https3Slot
	for i := 0; len(overflow) < 2; i++ {
		s := admit(net.IPv4(198, 51, byte(i), 1))
		if s == nil {
			t.Fatal("refused before the overflow was full")
		}
		if s.overflow {
			overflow = append(overflow, s)
		}
	}
	if got := inBudget(); got != a.preAuthCap {
		t.Fatalf("%d in the room, want %d", got, a.preAuthCap)
	}
	// The first overflow handshake stalls.
	stalled, aborted := overflow[0], false
	a.mu.Lock()
	stalled.started = time.Now().Add(-stalledHandshakeAfter - time.Minute)
	stalled.abort = func() { aborted = true }
	a.mu.Unlock()
	if overflow[1].serve(nil, time.Now(), func() {}, true) {
		t.Fatal("an overflow slot was served with no place within the budget")
	}
	if aborted {
		t.Fatal("an overflow slot closed another overflow handshake for a place it does not free")
	}
	newcomer := admit(net.IPv4(203, 0, 113, 1))
	if newcomer == nil || !aborted {
		t.Fatal("a newcomer at a full room did not take the stalled overflow handshake's place")
	}
	if !newcomer.overflow {
		t.Fatal("a newcomer that closed an overflow handshake took a place within the budget")
	}
	if got := inBudget(); got > a.preAuthCap {
		t.Fatalf("%d in the room, over %d", got, a.preAuthCap)
	}
	cancel()
	waitAdmissionEmpty(t, a)
}
