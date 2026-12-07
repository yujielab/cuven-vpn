package cuventransport

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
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
	setPreAuthEvictAfter(t, time.Hour) // other addresses' connections are never old enough: only own ones may go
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
	var others []*https3Slot
	for i := range 4 {
		others = append(others, admit(net.IPv4(198, 51, 100, byte(1+i)), true))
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
		a.mu.Lock()
		unauthorized, total := a.unauthorizedLocked(), a.total
		a.mu.Unlock()
		if unauthorized > a.preAuthCap || total > a.budget {
			t.Fatalf("after %d: %d unauthorized (room %d), %d in all (budget %d)", i, unauthorized, a.preAuthCap, total, a.budget)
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
	accepted(phantoms[0], 2*time.Second)
	accepted(phantoms[1], 3*time.Second)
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
		accepted(slot, 2*time.Second)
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
