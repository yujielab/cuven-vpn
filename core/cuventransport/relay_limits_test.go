package cuventransport

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// newTestRelay returns a raw UDP relay whose packets the test passes to
// handle itself, so the test controls the time the rate limits see and can
// inspect the relay's state without a data race.
func newTestRelay(t *testing.T, cfg RelayConfig) (*udpRelay, *net.UDPConn) {
	t.Helper()
	upstream := localSocket(t)
	cfg.Upstream = socketAddr(upstream)
	r, err := newUDPRelay(localSocket(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.close)
	return r, upstream
}

func (r *udpRelay) deliver(now time.Time, remote netip.AddrPort, packet []byte) {
	var cleartext [MaxDatagramSize]byte
	r.handle(now, remote, packet, cleartext[:0])
}

func (c *freshnessCache) size() int {
	return len(c.current.nonces) + len(c.previous.nonces)
}

// transportData is a WireGuard transport data message header and payload.
func transportData(index uint32, counter uint64) []byte {
	data := make([]byte, 32)
	data[0] = 4
	binary.LittleEndian.PutUint32(data[4:8], index)
	binary.LittleEndian.PutUint64(data[8:16], counter)
	return data
}

func fakeSource(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 40000)
}

// confirmSession creates a session for client and lets WireGuard answer it.
func confirmSession(t *testing.T, r *udpRelay, upstream, client *net.UDPConn, codec *Codec, now time.Time) {
	t.Helper()
	r.deliver(now, socketAddr(client), encode(t, codec, Data, transportData(1, 0)))
	_, peer := read(t, upstream)
	write(t, upstream, peer, wireGuardData(9))
	read(t, client)
	if p := r.peers[socketAddr(client)]; p == nil || !p.confirmed.Load() {
		t.Fatal("session was not confirmed")
	}
}

func probeAnswered(t *testing.T, r *udpRelay, now time.Time, socket *net.UDPConn, codec *Codec) bool {
	t.Helper()
	r.deliver(now, socketAddr(socket), encode(t, codec, Probe, bytes.Repeat([]byte{5}, TokenSize)))
	// 2 s, not 300 ms: under -race on a loaded CI runner the ProbeAck can take longer than 300 ms, which read as
	// "not answered" (3a8188cb's Core tests). A longer wait makes the "must not answer" checks stricter, not looser.
	if err := socket.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [MaxDatagramSize]byte
	n, _, err := socket.ReadFromUDPAddrPort(buf[:])
	if err != nil {
		return false
	}
	kind, _, err := codec.Open(ServerToClient, buf[:n])
	return err == nil && kind == ProbeAck
}

// TestRelayReplayedSessionDataCannotFillFreshnessCache is the regression test
// for an observer without the key that replayed a busy client's session data
// from rotating ports of its own address. Every replay was a new nonce for the
// shared cache, so after 65,536 of them no Probe and no new session was
// accepted from anyone, and the client's own health probes failed too.
func TestRelayReplayedSessionDataCannotFillFreshnessCache(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)})
	codec := testVersionCodec(t, 7, Version3)
	client, victim := localSocket(t), localSocket(t)
	now := time.Now() // Fixed, so no rate limit refills during the attack.
	confirmSession(t, r, upstream, client, codec, now)

	// The client's traffic: some was carried, the rest the observer holds
	// back and sends first.
	captured := make([][]byte, freshNonceCapacity+4000)
	for i := range captured {
		captured[i] = encode(t, codec, Data, transportData(1, uint64(i+1)))
		if i < 2000 {
			r.deliver(now, socketAddr(client), captured[i])
		}
	}
	before := r.fresh.size()
	observer := netip.MustParseAddr("127.0.0.2")
	for i := len(captured) - 1; i >= 0; i-- {
		r.deliver(now, netip.AddrPortFrom(observer, uint16(40000+i%5)), captured[i])
	}
	if grown := r.fresh.size() - before; grown > 8*defaultMaxPeersPerIP {
		t.Fatalf("one source added %d nonces to the shared cache", grown)
	}
	if !probeAnswered(t, r, now, victim, codec) {
		t.Fatal("a new client's probe was refused after the replay flood")
	}
	if !probeAnswered(t, r, now, client, codec) {
		t.Fatal("the session's own health probe was refused after the replay flood")
	}
}

// TestRelayDropsCopiesOfSessionData checks that WireGuard transport data a
// session has carried is dropped from any other address without using the
// shared cache, while a client that moves to a new address keeps working.
func TestRelayDropsCopiesOfSessionData(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)})
	codec := testVersionCodec(t, 7, Version3)
	client, moved := localSocket(t), localSocket(t)
	now := time.Now()
	confirmSession(t, r, upstream, client, codec, now)

	var carried [][]byte
	for _, index := range []uint32{1, 2} { // Data of two keypairs, as after a rekey.
		for counter := range uint64(300) {
			packet := encode(t, codec, Data, transportData(index, counter+1))
			r.deliver(now, socketAddr(client), packet)
			carried = append(carried, packet)
		}
	}
	drain(upstream)
	before := r.fresh.size()
	for i, packet := range carried {
		r.deliver(now, fakeSource(i), packet) // One packet per /24, below every rate limit.
	}
	if r.fresh.size() != before || len(r.peers) != 1 {
		t.Fatalf("copies of session data added %d nonces and %d sessions", r.fresh.size()-before, len(r.peers)-1)
	}
	expectSilence(t, upstream, "relay forwarded a copy of session data")

	r.deliver(now, socketAddr(moved), encode(t, codec, Data, transportData(2, 301)))
	if request, from := read(t, upstream); !bytes.Equal(request, transportData(2, 301)) || from == socketAddr(client) {
		t.Fatal("a client that moved to a new address was not admitted")
	}
}

func socketOn(t *testing.T, ip net.IP) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(func() { socket.Close() })
	return socket
}

func drain(socket *net.UDPConn) {
	var buf [MaxDatagramSize]byte
	for {
		_ = socket.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, _, err := socket.ReadFromUDPAddrPort(buf[:]); err != nil {
			return
		}
	}
}

// TestRelayFreshnessInsertLimits checks that sources together cannot fill the
// shared cache, that confirmed sessions keep answering health probes while
// the shared limit is exhausted, and that new clients get in once it refills.
func TestRelayFreshnessInsertLimits(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)})
	codec := testVersionCodec(t, 7, Version3)
	client, victim := localSocket(t), localSocket(t)
	now := time.Now()
	confirmSession(t, r, upstream, client, codec, now)

	before := r.fresh.size()
	for i := range 4 * freshInsertBurst {
		// New nonces, as from a key holder or a replay of a session that
		// has ended, from many networks.
		r.deliver(now, fakeSource(i), encode(t, codec, Probe, bytes.Repeat([]byte{4}, TokenSize)))
	}
	if grown := r.fresh.size() - before; grown > freshInsertBurst {
		t.Fatalf("sources added %d nonces at once, want at most %d", grown, freshInsertBurst)
	}
	if !probeAnswered(t, r, now, client, codec) {
		t.Fatal("a confirmed session's probe depended on the exhausted shared limit")
	}
	if probeAnswered(t, r, now, victim, codec) {
		t.Fatal("shared insert limit was not enforced")
	}
	if !probeAnswered(t, r, now.Add(time.Second), victim, codec) {
		t.Fatal("new clients stayed locked out after the limit refilled")
	}
	if limit := freshInsertBurst + freshInsertRate*int((freshNoncePeriod+freshNonceMaxHold)/time.Second); limit >= freshNonceCapacity {
		t.Fatalf("the shared limit admits %d nonces per generation, above the capacity %d", limit, freshNonceCapacity)
	}
}

func TestRelayConfirmedSessionProbeLimit(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)})
	codec := testVersionCodec(t, 7, Version3)
	client := localSocket(t)
	now := time.Now()
	confirmSession(t, r, upstream, client, codec, now)
	shared := r.fresh.size()
	for i := range int(sessionProbeLimit.burst) {
		if !probeAnswered(t, r, now, client, codec) {
			t.Fatalf("probe %d within the burst was refused", i)
		}
	}
	if probeAnswered(t, r, now, client, codec) {
		t.Fatal("a session sent probes above its limit")
	}
	if r.fresh.size() != shared || r.sessionProbes.size() != int(sessionProbeLimit.burst) {
		t.Fatalf("confirmed session probes went to the wrong pool: %d shared, %d session", r.fresh.size()-shared, r.sessionProbes.size())
	}
	if !probeAnswered(t, r, now.Add(time.Second), client, codec) {
		t.Fatal("session probe limit did not refill")
	}
}

// TestRelayDoesNotSpendNoncesWithoutRoom checks that Data that cannot get a
// session does not use the shared cache.
func TestRelayDoesNotSpendNoncesWithoutRoom(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeers: 1})
	codec := testVersionCodec(t, 7, Version3)
	client := localSocket(t)
	now := time.Now()
	confirmSession(t, r, upstream, client, codec, now)
	before := r.fresh.size()
	for i := range 100 {
		r.deliver(now, fakeSource(i), encode(t, codec, Data, transportData(uint32(1000+i), 1)))
	}
	if r.fresh.size() != before || len(r.peers) != 1 {
		t.Fatal("relay recorded nonces for sessions it had no room for")
	}
}

// TestRelayTrialDecryptionLimits is the regression test for unlimited trial
// decryption with every key on the relay's only read loop.
func TestRelayTrialDecryptionLimits(t *testing.T) {
	keys := make([][]byte, maxRelayKeys)
	for i := range keys {
		keys[i] = bytes.Repeat([]byte{byte(i + 1)}, KeySize)
	}
	r, upstream := newTestRelay(t, RelayConfig{Keys: keys})
	codec, other := testVersionCodec(t, 1, Version3), testVersionCodec(t, 2, Version3)
	client, flooder := localSocket(t), socketOn(t, net.IPv4(127, 0, 0, 2))
	now := time.Now()
	confirmSession(t, r, upstream, client, codec, now)

	// A session's packets are opened only with the session's key.
	if probeAnswered(t, r, now, client, other) {
		t.Fatal("relay tried other keys for a packet from a session's address")
	}

	// Junk from one address uses up only that address's allowance.
	junk := bytes.Repeat([]byte{0x5a}, MaxDatagramSize)
	for range 1000 {
		r.deliver(now, socketAddr(flooder), junk)
	}
	if probeAnswered(t, r, now, flooder, codec) {
		t.Fatal("trial decryption of one address was not limited")
	}
	probe := localSocket(t)
	if !probeAnswered(t, r, now, probe, codec) {
		t.Fatal("junk from one address blocked another address")
	}
	if !probeAnswered(t, r, now.Add(time.Second), flooder, codec) {
		t.Fatal("per-address trial limit did not refill")
	}

	// Junk from many networks exhausts only the shared allowance, and
	// sessions keep working.
	for i := range 2 * trialRate / maxRelayKeys {
		r.deliver(now, fakeSource(i), junk)
	}
	if probeAnswered(t, r, now, localSocket(t), codec) {
		t.Fatal("shared trial decryption limit was not enforced")
	}
	r.deliver(now, socketAddr(client), encode(t, codec, Data, transportData(1, 1)))
	if request, _ := read(t, upstream); !bytes.Equal(request, transportData(1, 1)) {
		t.Fatal("session traffic was dropped during a junk flood")
	}
	if !probeAnswered(t, r, now, client, codec) {
		t.Fatal("session probe was dropped during a junk flood")
	}
}

// TestRelayLegacyProbeRingSurvivesData is the regression test for legacy
// relays, whose session data pushed probe nonces out of the shared ring, so
// a captured probe was answered again once the time-based cache rotated.
func TestRelayLegacyProbeRingSurvivesData(t *testing.T) {
	for _, version := range []Version{Version1, Version2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Version: version})
			codec := testVersionCodec(t, 7, version)
			client, censor := localSocket(t), localSocket(t)
			now := time.Now()
			probe := encode(t, codec, Probe, bytes.Repeat([]byte{3}, TokenSize))
			r.deliver(now, socketAddr(client), probe)
			readPacket(t, client)
			confirmSession(t, r, upstream, client, codec, now)
			for i := range replayCapacity {
				r.deliver(now, socketAddr(client), encode(t, codec, Data, transportData(1, uint64(i+1))))
			}
			later := now.Add(4 * (freshNoncePeriod + freshNonceMaxHold))
			r.fresh.add(later, bytes.Repeat([]byte{0xee}, v3NonceSize)) // Rotates the time-based cache.
			r.deliver(later, socketAddr(censor), probe)
			expectSilence(t, censor, "legacy relay answered a replayed probe after session data")
		})
	}
}

func TestSourceLimiter(t *testing.T) {
	l := newSourceLimiter(sourceLimit{rate: 1, burst: 2}, sourceLimit{rate: 2, burst: 3}, sourceLimit{rate: 10, burst: 5})
	now := time.Now()
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1")
	if !l.allow(now, a, 1) || !l.allow(now, a, 1) || l.allow(now, a, 1) {
		t.Fatal("per-address burst not enforced")
	}
	// The /24 has one token left; a refusal elsewhere takes none.
	if !l.allow(now, b, 1) || l.allow(now, b, 1) {
		t.Fatal("per-/24 burst not enforced")
	}
	if !l.allow(now, c, 1) || l.allow(now, c, 5) {
		t.Fatal("shared cost not enforced")
	}
	if !l.allow(now.Add(time.Second), a, 1) {
		t.Fatal("limiter did not refill")
	}
	v6 := newSourceLimiter(sourceLimit{rate: 0, burst: 1}, sourceLimit{rate: 0, burst: 2}, sourceLimit{rate: 0, burst: 100})
	if !v6.allow(now, netip.MustParseAddr("2001:db8:1:1::1"), 1) || v6.allow(now, netip.MustParseAddr("2001:db8:1:1::2"), 1) {
		t.Fatal("an IPv6 /64 was not limited as one source")
	}
	if !v6.allow(now, netip.MustParseAddr("2001:db8:1:2::1"), 1) || v6.allow(now, netip.MustParseAddr("2001:db8:1:3::1"), 1) {
		t.Fatal("an IPv6 /48 was not limited as one network")
	}
	if !v6.allow(now, netip.MustParseAddr("2001:db8:2::1"), 1) {
		t.Fatal("another IPv6 /48 was limited")
	}
	for _, test := range []struct{ in, want string }{
		{"192.0.2.7", "192.0.2.0"},
		{"::ffff:192.0.2.7", "192.0.2.0"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1::"},
	} {
		if got := widePrefix(netip.MustParseAddr(test.in)); got != netip.MustParseAddr(test.want) {
			t.Errorf("widePrefix(%s) = %s, want %s", test.in, got, test.want)
		}
	}
}

// TestRelayCGNATDevices (PROBE-D): at MaxPeersPerIP 16, 40 confirmed sessions
// from one address are all relayed; unconfirmed ones from that address are
// still held to 16, the newest replacing the oldest, and the confirmed
// sessions are never evicted for them.
func TestRelayCGNATDevices(t *testing.T) {
	const devices = 40
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeers: 128})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	clients := make([]*net.UDPConn, devices)
	for i := range clients {
		clients[i] = localSocket(t)
		// Each device has its own WireGuard index: one index's counters
		// repeated from another address are dropped as copies.
		r.deliver(now, socketAddr(clients[i]), encode(t, codec, Data, transportData(uint32(10+i), 0)))
		_, peer := read(t, upstream)
		write(t, upstream, peer, wireGuardData(9))
		read(t, clients[i])
	}
	for i, client := range clients {
		r.deliver(now, socketAddr(client), encode(t, codec, Data, transportData(uint32(100+i), 1)))
		if request, _ := read(t, upstream); !bytes.Equal(request, transportData(uint32(100+i), 1)) {
			t.Fatalf("device %d was not relayed", i)
		}
	}
	var pending []netip.AddrPort
	for i := range defaultMaxPeersPerIP + 4 {
		now = now.Add(time.Millisecond) // distinct creation times, so "oldest" is defined
		socket := localSocket(t)
		r.deliver(now, socketAddr(socket), encode(t, codec, Data, transportData(uint32(1000+i), 0)))
		read(t, upstream)
		pending = append(pending, socketAddr(socket))
	}
	unconfirmed := 0
	for _, peer := range r.peers {
		if !peer.confirmed.Load() {
			unconfirmed++
		}
	}
	if unconfirmed != defaultMaxPeersPerIP {
		t.Fatalf("%d unconfirmed sessions from one address, want %d", unconfirmed, defaultMaxPeersPerIP)
	}
	for _, old := range pending[:4] {
		if r.peers[old] != nil {
			t.Fatal("an older unconfirmed session outlived the per-IP limit")
		}
	}
	for i, client := range clients {
		if p := r.peers[socketAddr(client)]; p == nil || !p.confirmed.Load() {
			t.Fatalf("confirmed device %d was evicted", i)
		}
	}
}

// confirmDevice opens a session from client under codec with its own
// WireGuard index and has the upstream answer with frame. It returns the
// session's upstream address.
func confirmDevice(t *testing.T, r *udpRelay, upstream, client *net.UDPConn, codec *Codec, now time.Time,
	index uint32, frame []byte) netip.AddrPort {
	t.Helper()
	r.deliver(now, socketAddr(client), encode(t, codec, Data, transportData(index, 0)))
	_, peer := read(t, upstream)
	write(t, upstream, peer, frame)
	read(t, client)
	return peer
}

// lapse makes WireGuard's last answer to the session at addr ago old, as when
// WireGuard roamed away from it or stopped answering it.
func lapse(t *testing.T, r *udpRelay, addr netip.AddrPort, ago time.Duration) {
	t.Helper()
	p := r.peers[addr]
	if p == nil {
		t.Fatal("no session to lapse")
	}
	p.lastConfirmed.Store(time.Now().Add(-ago).UnixNano())
}

// abandoned is older than any answered window.
var abandoned = 2 * answeredWindow

// cookieReply is a WireGuard cookie reply (type 3, 64 bytes).
func cookieReply() []byte {
	frame := bytes.Repeat([]byte{0x33}, 64)
	copy(frame, []byte{3, 0, 0, 0})
	return frame
}

// TestRelayCookieReplyDoesNotConfirm (R1): WireGuard answers any initiation
// with a valid MAC1 with a cookie reply under load, so a cookie reply is
// forwarded but leaves the session unconfirmed and counted per address.
func TestRelayCookieReplyDoesNotConfirm(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeersPerIP: 1})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	first, second := localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, first, codec, now, 1, cookieReply())
	if p := r.peers[socketAddr(first)]; p == nil || p.confirmed.Load() {
		t.Fatal("a cookie reply confirmed the session")
	}
	// Still counted per address: at MaxPeersPerIP 1 the next session replaces it.
	confirmDevice(t, r, upstream, second, codec, now.Add(time.Millisecond), 2, cookieReply())
	if r.peers[socketAddr(first)] != nil || r.peers[socketAddr(second)] == nil {
		t.Fatal("a cookie-answered session was exempt from the per-IP limit")
	}
	for i, frame := range [][]byte{wireGuardData(9), handshakeResponse()} {
		client := localSocket(t)
		now = now.Add(time.Millisecond)
		confirmDevice(t, r, upstream, client, codec, now, uint32(10+i), frame)
		if p := r.peers[socketAddr(client)]; p == nil || !p.confirmed.Load() {
			t.Fatalf("type %d did not confirm", frame[0])
		}
	}
}

// handshakeResponse is a WireGuard handshake response (type 2, 92 bytes).
func handshakeResponse() []byte {
	frame := bytes.Repeat([]byte{0x22}, 92)
	copy(frame, []byte{2, 0, 0, 0})
	return frame
}

// TestRelayMaxSessionsPerKey (lead): the raw UDP relay applies
// MaxSessionsPerKey as HTTPS does. 40 devices behind one address on 32 keys
// (the raw relay's maximum) at 2 per key all keep their sessions; a third
// session of one key ends that key's oldest and no other.
func TestRelayMaxSessionsPerKey(t *testing.T) {
	keys := make([][]byte, maxRelayKeys)
	codecs := make([]*Codec, maxRelayKeys)
	for i := range keys {
		keys[i] = bytes.Repeat([]byte{byte(i + 1)}, KeySize)
		codecs[i] = testVersionCodec(t, byte(i+1), Version3)
	}
	r, upstream := newTestRelay(t, RelayConfig{Keys: keys, MaxPeers: 128, MaxSessionsPerKey: 2})
	now := time.Now()
	var devices []*net.UDPConn
	for i := range 40 {
		now = now.Add(time.Millisecond)
		client := localSocket(t)
		confirmDevice(t, r, upstream, client, codecs[i%maxRelayKeys], now, uint32(10+i), wireGuardData(9))
		devices = append(devices, client)
	}
	for i, client := range devices {
		if p := r.peers[socketAddr(client)]; p == nil || !p.confirmed.Load() {
			t.Fatalf("device %d lost its session", i)
		}
	}
	// Key 0 holds devices 0 and 32; a third session waits over the cap. Once
	// WireGuard answers it and no longer answers device 0 (it moved), it
	// takes device 0's place.
	third := localSocket(t)
	confirmDevice(t, r, upstream, third, codecs[0], now.Add(time.Millisecond), 99, wireGuardData(9))
	sendData(t, r, upstream, third, codecs[0], now.Add(2*time.Millisecond), 99, 1)
	if r.peers[socketAddr(devices[0])] == nil || !r.peers[socketAddr(third)].overKey {
		t.Fatal("an answered newcomer ended a session WireGuard still answers")
	}
	lapse(t, r, socketAddr(devices[0]), abandoned)
	r.sweep(now.Add(3 * time.Millisecond))
	if r.peers[socketAddr(devices[0])] != nil {
		t.Fatal("the key's oldest session survived a third")
	}
	if r.peers[socketAddr(devices[32])] == nil || r.peers[socketAddr(third)] == nil || len(r.peers) != 40 {
		t.Fatalf("wrong sessions ended: %d left", len(r.peers))
	}
	for i := 1; i < 32; i++ {
		if r.peers[socketAddr(devices[i])] == nil {
			t.Fatalf("another key's device %d was ended", i)
		}
	}
}

// TestRelayKeyCapFreesSlotWhenFull (R1): with MaxPeers filled by confirmed
// sessions, a device of a key at MaxSessionsPerKey that comes back from a new
// address (NAT rebinding) is admitted at once: its old session ends and frees
// the slot, and no other key's session is touched.
func TestRelayKeyCapFreesSlotWhenFull(t *testing.T) {
	const peers = 4
	keys := make([][]byte, peers)
	codecs := make([]*Codec, peers)
	for i := range keys {
		keys[i] = bytes.Repeat([]byte{byte(i + 1)}, KeySize)
		codecs[i] = testVersionCodec(t, byte(i+1), Version3)
	}
	r, upstream := newTestRelay(t, RelayConfig{Keys: keys, MaxPeers: peers, MaxSessionsPerKey: 1})
	now := time.Now()
	devices := make([]*net.UDPConn, peers)
	for i := range devices {
		now = now.Add(time.Millisecond)
		devices[i] = localSocket(t)
		confirmDevice(t, r, upstream, devices[i], codecs[i], now, uint32(10+i), wireGuardData(9))
	}
	rebound := localSocket(t)
	confirmDevice(t, r, upstream, rebound, codecs[0], now.Add(time.Millisecond), 99, wireGuardData(9))
	lapse(t, r, socketAddr(devices[0]), abandoned) // WireGuard roamed to the new address
	sendData(t, r, upstream, rebound, codecs[0], now.Add(2*time.Millisecond), 99, 1)
	if r.peers[socketAddr(devices[0])] != nil || r.peers[socketAddr(rebound)] == nil || len(r.peers) != peers {
		t.Fatalf("the rebound device was not admitted in its old session's place: %d sessions", len(r.peers))
	}
	for i := 1; i < peers; i++ {
		if r.peers[socketAddr(devices[i])] == nil {
			t.Fatalf("key %d's session was ended", i)
		}
	}
}

// sendData sends one transport message from client and reads it upstream.
func sendData(t *testing.T, r *udpRelay, upstream, client *net.UDPConn, codec *Codec, now time.Time, index uint32,
	counter uint64) {
	t.Helper()
	r.deliver(now, socketAddr(client), encode(t, codec, Data, transportData(index, counter)))
	if request, _ := read(t, upstream); !bytes.Equal(request, transportData(index, counter)) {
		t.Fatal("transport data was not forwarded")
	}
}

// handshakeInitiation is a WireGuard handshake initiation (type 1, 148 bytes).
func handshakeInitiation(tag byte) []byte {
	frame := bytes.Repeat([]byte{tag}, 148)
	copy(frame, []byte{1, 0, 0, 0})
	return frame
}

// TestRelayReplayCannotEndSession (lead review of PROBE-D, MAJOR): an observer
// without the key replays the victim's in-session envelopes from another
// address under MaxSessionsPerKey 1. The victim's confirmed session survives:
// a handshake envelope is refused as a replay (its nonce is in the shared
// cache), and a transport envelope of a previous keypair after the victim
// rebuilt makes only an unconfirmed session, which never ends a confirmed one
// and is swept.
func TestRelayReplayCannotEndSession(t *testing.T) {
	for _, version := range []Version{Version3, Version2} {
		t.Run(fmt.Sprint("v", version), func(t *testing.T) {
			key := bytes.Repeat([]byte{7}, KeySize)
			r, upstream := newTestRelay(t, RelayConfig{Key: key, MaxSessionsPerKey: 1, Version: version})
			codec := testVersionCodec(t, 7, version)
			now := time.Now()
			victim, attacker := localSocket(t), localSocket(t)
			confirmDevice(t, r, upstream, victim, codec, now, 1, wireGuardData(9))

			// The rekey initiation, sent in-session and captured.
			initiation := encode(t, codec, Data, handshakeInitiation(0x11))
			r.deliver(now, socketAddr(victim), initiation)
			read(t, upstream)
			if version == Version2 {
				// The legacy ring has rotated past it: v2 has no timestamp.
				r.legacyData = newReplayCache(replayCapacity)
			}
			r.deliver(now.Add(time.Second), socketAddr(attacker), initiation)
			if version == Version3 {
				expectSilence(t, upstream, "a replayed in-session handshake started a session")
			} else {
				drain(upstream) // v2: no shared cache entry outlives the ring; the key rule must hold
			}
			if r.peers[socketAddr(victim)] == nil {
				t.Fatal("a replayed handshake ended the victim's session")
			}
			r.sweep(now.Add(unconfirmedPeerTTL + time.Second))
			if r.peers[socketAddr(victim)] == nil || r.peers[socketAddr(attacker)] != nil {
				t.Fatal("after the sweep: victim gone or the replay's session kept")
			}

			// Previous-keypair transport data replayed after the victim rebuilt
			// from a new address: replaysSession no longer knows the index.
			old := encode(t, codec, Data, transportData(1, 5))
			r.deliver(now, socketAddr(victim), old)
			read(t, upstream)
			rebuilt := localSocket(t)
			r.remove(socketAddr(victim))
			confirmDevice(t, r, upstream, rebuilt, codec, now.Add(2*time.Second), 2, wireGuardData(9))
			sendData(t, r, upstream, rebuilt, codec, now.Add(2*time.Second), 2, 1)
			r.deliver(now.Add(3*time.Second), socketAddr(attacker), old)
			drain(upstream)
			if r.peers[socketAddr(rebuilt)] == nil {
				t.Fatal("a replayed transport envelope ended the rebuilt session")
			}
		})
	}
}

// TestRelayJunkDoesNotKeepConfirmation (minor a): a session WireGuard stopped
// answering for longer than the answered window counts as unconfirmed again,
// however much junk keeps it active, so it is held to MaxPeersPerIP and can be
// evicted.
func TestRelayJunkDoesNotKeepConfirmation(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeersPerIP: 1,
		IdleTimeout: time.Minute})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	stale, fresh := localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, stale, codec, now, 1, wireGuardData(9))
	later := now.Add(answeredWindow + time.Minute)
	for at, i := now.Add(40*time.Second), 0; at.Before(later); at, i = at.Add(40*time.Second), i+1 {
		sendData(t, r, upstream, stale, codec, at, 1, uint64(10+i)) // junk WireGuard never answers
	}
	if r.answered(later, r.peers[socketAddr(stale)]) {
		t.Fatal("a session unanswered for IdleTimeout is still live")
	}
	r.deliver(later, socketAddr(fresh), encode(t, codec, Data, transportData(2, 0)))
	read(t, upstream)
	if r.peers[socketAddr(stale)] != nil || r.peers[socketAddr(fresh)] == nil {
		t.Fatal("the stale session was still exempt from the per-IP limit")
	}
}

// TestRelayCookieSessionWaitsForRetry (minor b): a cookie-answered session
// outlives unconfirmedPeerTTL until cookiePeerTTL, so WireGuard's MAC2 retry
// finds it, and is evicted after sessions without any answer.
func TestRelayCookieSessionWaitsForRetry(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeersPerIP: 2})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	cookie, silent, third := localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, cookie, codec, now, 1, cookieReply())
	r.deliver(now.Add(time.Millisecond), socketAddr(silent), encode(t, codec, Data, transportData(2, 0)))
	read(t, upstream)
	// At the per-IP limit, the silent session goes first although it is newer.
	r.deliver(now.Add(2*time.Millisecond), socketAddr(third), encode(t, codec, Data, transportData(3, 0)))
	read(t, upstream)
	if r.peers[socketAddr(silent)] != nil || r.peers[socketAddr(cookie)] == nil {
		t.Fatal("the cookie-answered session was evicted before the silent one")
	}
	r.sweep(now.Add(unconfirmedPeerTTL + 500*time.Millisecond))
	if r.peers[socketAddr(cookie)] == nil {
		t.Fatal("the cookie-answered session was swept before the MAC2 retry")
	}
	r.sweep(now.Add(cookiePeerTTL))
	if r.peers[socketAddr(cookie)] != nil {
		t.Fatal("the cookie-answered session outlived cookiePeerTTL")
	}
}

// TestRelaySettleEndsLeastRecentlyAnswered (R1, lead): on a shared key at its
// cap, a rebinding device's new session waits while WireGuard answers both old
// sessions; once WireGuard stops answering the device's abandoned one, that one
// goes, not another device that connected first and is still answered.
func TestRelaySettleEndsLeastRecentlyAnswered(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 2})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	b, a, rebound := localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, b, codec, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, a, codec, now.Add(time.Millisecond), 2, wireGuardData(9))
	confirmDevice(t, r, upstream, rebound, codec, now.Add(2*time.Millisecond), 3, wireGuardData(9))
	sendData(t, r, upstream, rebound, codec, now.Add(3*time.Millisecond), 3, 1)
	if r.peers[socketAddr(a)] == nil || r.peers[socketAddr(b)] == nil || !r.peers[socketAddr(rebound)].overKey {
		t.Fatal("a session WireGuard still answers was ended")
	}
	// Both unanswered; a was created after b but answered less recently, so a
	// goes: the rule is least recently answered, not oldest created.
	lapse(t, r, socketAddr(a), abandoned+time.Minute)
	lapse(t, r, socketAddr(b), abandoned)
	r.sweep(now.Add(4 * time.Millisecond))
	if r.peers[socketAddr(a)] != nil || r.peers[socketAddr(b)] == nil || r.overKey != 0 {
		t.Fatalf("a=%v b=%v: not the least recently answered session ended", r.peers[socketAddr(a)] != nil,
			r.peers[socketAddr(b)] != nil)
	}
}

// TestRelayOverCapSlotPerKey (R1): a replay feed of one key's envelopes from
// many addresses holds at most that key's one over-cap slot. It cannot starve
// another key's rebinding, and the key's real client takes the slot back on
// its next packet and settles once WireGuard answers it.
func TestRelayOverCapSlotPerKey(t *testing.T) {
	keyA, keyB := bytes.Repeat([]byte{1}, KeySize), bytes.Repeat([]byte{2}, KeySize)
	r, upstream := newTestRelay(t, RelayConfig{Keys: [][]byte{keyA, keyB}, MaxPeers: 64, MaxSessionsPerKey: 1})
	codecA, codecB := testVersionCodec(t, 1, Version3), testVersionCodec(t, 2, Version3)
	now := time.Now()
	a, b := localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codecA, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, b, codecB, now, 2, wireGuardData(9))
	// A feed of key A newcomers that WireGuard never answers.
	for i := range 12 {
		now = now.Add(time.Millisecond)
		r.deliver(now, socketAddr(localSocket(t)), encode(t, codecA, Data, transportData(uint32(100+i), 0)))
		read(t, upstream)
		if r.overKey != 1 {
			t.Fatalf("after %d replays: %d over-cap sessions, want 1", i+1, r.overKey)
		}
	}
	// Key B's device rebinds meanwhile and settles.
	reboundB := localSocket(t)
	confirmDevice(t, r, upstream, reboundB, codecB, now.Add(time.Millisecond), 200, wireGuardData(9))
	lapse(t, r, socketAddr(b), abandoned)
	sendData(t, r, upstream, reboundB, codecB, now.Add(2*time.Millisecond), 200, 1)
	if r.peers[socketAddr(b)] != nil || r.peers[socketAddr(reboundB)] == nil {
		t.Fatal("key B's rebinding was starved by key A's replay feed")
	}
	// Key A's real client takes its key's slot from the feed and settles.
	reboundA := localSocket(t)
	confirmDevice(t, r, upstream, reboundA, codecA, now.Add(3*time.Millisecond), 300, wireGuardData(9))
	lapse(t, r, socketAddr(a), abandoned)
	sendData(t, r, upstream, reboundA, codecA, now.Add(4*time.Millisecond), 300, 1)
	if r.peers[socketAddr(a)] != nil || r.peers[socketAddr(reboundA)] == nil || r.overKey != 0 {
		t.Fatalf("key A's real client did not win its slot: %d over-cap", r.overKey)
	}
}

// TestRelayKeyEvictSparesPending (R1): keyEvict ends the key's unconfirmed
// session, never its pending over-cap newcomer, which still settles when
// WireGuard answers it. Reachable when the key's older sessions idle out while
// the newcomer waits, so a later session is admitted under the cap.
func TestRelayKeyEvictSparesPending(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 2})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	a, b, pending, later, last := localSocket(t), localSocket(t), localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codec, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, b, codec, now.Add(time.Millisecond), 2, wireGuardData(9))
	r.deliver(now.Add(2*time.Millisecond), socketAddr(pending), encode(t, codec, Data, transportData(3, 0)))
	_, pendingUp := read(t, upstream)
	if p := r.peers[socketAddr(pending)]; p == nil || !p.overKey {
		t.Fatal("the third session did not wait over the cap")
	}
	r.remove(socketAddr(a)) // a and b idle out
	r.remove(socketAddr(b))
	r.deliver(now.Add(3*time.Millisecond), socketAddr(later), encode(t, codec, Data, transportData(4, 0)))
	read(t, upstream) // under the cap, unconfirmed
	r.deliver(now.Add(4*time.Millisecond), socketAddr(last), encode(t, codec, Data, transportData(5, 0)))
	read(t, upstream)
	if r.peers[socketAddr(pending)] == nil || r.peers[socketAddr(later)] != nil {
		t.Fatal("keyEvict ended the pending newcomer instead of the unconfirmed session")
	}
	write(t, upstream, pendingUp, wireGuardData(9))
	read(t, pending)
	sendData(t, r, upstream, pending, codec, now.Add(5*time.Millisecond), 3, 1)
	if p := r.peers[socketAddr(pending)]; p == nil || p.overKey || r.overKey != 0 {
		t.Fatalf("the pending newcomer did not settle: %d over-cap", r.overKey)
	}
}

// TestRelayTwoRebindsBothAdmitted (lead round 3, MAJOR 1): two devices of a
// shared key at its cap rebind at once (a router reboot, a CGNAT remap). The
// first newcomer is answered and waits over the cap; the second is admitted at
// once too (an answered over-cap session does not hold the key's slot), and
// both settle once WireGuard stops answering the old sockets.
func TestRelayTwoRebindsBothAdmitted(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 2})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	a, b, newA, newB := localSocket(t), localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codec, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, b, codec, now, 2, wireGuardData(9))
	confirmDevice(t, r, upstream, newA, codec, now.Add(time.Millisecond), 3, wireGuardData(9))
	confirmDevice(t, r, upstream, newB, codec, now.Add(2*time.Millisecond), 4, wireGuardData(9))
	if p := r.peers[socketAddr(newB)]; p == nil || !p.overKey || r.overKey != 2 {
		t.Fatal("the second rebinding device was not admitted at once")
	}
	lapse(t, r, socketAddr(a), abandoned)
	lapse(t, r, socketAddr(b), abandoned)
	r.sweep(now.Add(3 * time.Millisecond))
	if r.peers[socketAddr(a)] != nil || r.peers[socketAddr(b)] != nil || r.overKey != 0 || len(r.peers) != 2 {
		t.Fatalf("after the old sockets lapsed: %d sessions, %d over the cap", len(r.peers), r.overKey)
	}
}

// TestRelayIdleVictimSurvives (lead, MAJOR 1 and 2): an idle client sends
// keepalives WireGuard never answers and is answered only at rekeys, so its
// last answer can be older than IdleTimeout. Under MaxSessionsPerKey 1 a
// newcomer from another address (a v2 envelope out of the legacy ring, or a v3
// envelope the relay never received) does not end it, even when WireGuard
// genuinely answers the newcomer; the newcomer waits and idles out.
func TestRelayIdleVictimSurvives(t *testing.T) {
	for _, version := range []Version{Version3, Version2} {
		t.Run(fmt.Sprint("v", version), func(t *testing.T) {
			r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 1,
				Version: version, IdleTimeout: time.Minute})
			codec := testVersionCodec(t, 7, version)
			now := time.Now()
			victim, attacker := localSocket(t), localSocket(t)
			confirmDevice(t, r, upstream, victim, codec, now, 1, wireGuardData(9))
			lapse(t, r, socketAddr(victim), 100*time.Second) // last rekey 100 s ago
			sendData(t, r, upstream, victim, codec, now.Add(time.Second), 1, 1)
			if version == Version2 {
				r.legacyData = newReplayCache(replayCapacity)
			}
			// A genuine answer: the relay never saw this envelope before.
			confirmDevice(t, r, upstream, attacker, codec, now.Add(2*time.Second), 9, handshakeResponse())
			sendData(t, r, upstream, attacker, codec, now.Add(3*time.Second), 9, 1)
			r.sweep(now.Add(3 * time.Second))
			if r.peers[socketAddr(victim)] == nil {
				t.Fatal("an idle victim's session was ended by an answered newcomer")
			}
			if p := r.peers[socketAddr(attacker)]; p == nil || !p.overKey {
				t.Fatal("the newcomer did not wait over the cap")
			}
			sendData(t, r, upstream, victim, codec, now.Add(50*time.Second), 1, 2) // keepalive
			r.sweep(now.Add(64 * time.Second))                                     // the newcomer idled out
			if r.peers[socketAddr(victim)] == nil || r.peers[socketAddr(attacker)] != nil || r.overKey != 0 {
				t.Fatal("after the newcomer idled out: victim gone, newcomer kept, or the slot not freed")
			}
		})
	}
}

// TestRelayIdleCGNATDevices (lead, MAJOR 1c): 20 idle devices behind one
// address, each last answered 100 s ago (beyond IdleTimeout, within a rekey
// cycle), stay exempt from MaxPeersPerIP: a new device from that address is
// admitted and none of them is evicted.
func TestRelayIdleCGNATDevices(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeers: 128,
		IdleTimeout: time.Minute})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	devices := make([]*net.UDPConn, 20)
	for i := range devices {
		devices[i] = localSocket(t)
		confirmDevice(t, r, upstream, devices[i], codec, now, uint32(10+i), wireGuardData(9))
		lapse(t, r, socketAddr(devices[i]), 100*time.Second)
	}
	newcomer := localSocket(t)
	r.deliver(now.Add(time.Second), socketAddr(newcomer), encode(t, codec, Data, transportData(99, 0)))
	read(t, upstream)
	if r.peers[socketAddr(newcomer)] == nil {
		t.Fatal("the new device was refused")
	}
	for i, d := range devices {
		if r.peers[socketAddr(d)] == nil {
			t.Fatalf("idle device %d was evicted", i)
		}
	}
}

// TestRelaySettleUnderCapEndsNothing (lead, minor 3): when the key has dropped
// back below its cap, an answered over-cap newcomer just takes its place and
// ends nothing, even a session WireGuard no longer answers.
func TestRelaySettleUnderCapEndsNothing(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 2})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	a, b, pending := localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codec, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, b, codec, now, 2, wireGuardData(9))
	confirmDevice(t, r, upstream, pending, codec, now.Add(time.Millisecond), 3, wireGuardData(9))
	r.remove(socketAddr(b)) // idled out
	lapse(t, r, socketAddr(a), abandoned)
	sendData(t, r, upstream, pending, codec, now.Add(2*time.Millisecond), 3, 1)
	if r.peers[socketAddr(a)] == nil || r.peers[socketAddr(pending)].overKey || r.overKey != 0 {
		t.Fatal("settling under the cap ended a session or kept the slot")
	}
}

// TestRelayLapsedPendingReleased (lead): an over-cap newcomer WireGuard
// answered and then stopped answering gives up its slot at the sweep.
func TestRelayLapsedPendingReleased(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 1})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	a, pending := localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codec, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, pending, codec, now.Add(time.Millisecond), 2, wireGuardData(9))
	lapse(t, r, socketAddr(pending), abandoned)
	r.sweep(now.Add(2 * time.Millisecond))
	if r.peers[socketAddr(pending)] != nil || r.peers[socketAddr(a)] == nil || r.overKey != 0 {
		t.Fatal("the lapsed over-cap session kept its slot")
	}
}

// TestRelayHandshakeAllowanceNeverDrops (lead, minor 5): handshake envelopes
// above the per-session allowance (spoofed old ones from the session's own
// address, say) are still forwarded, only not recorded, so a genuine rekey
// initiation behind them is never dropped.
func TestRelayHandshakeAllowanceNeverDrops(t *testing.T) {
	for _, version := range []Version{Version3, Version2} {
		t.Run(fmt.Sprint("v", version), func(t *testing.T) {
			r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Version: version})
			codec := testVersionCodec(t, 7, version)
			now := time.Now()
			client := localSocket(t)
			confirmDevice(t, r, upstream, client, codec, now, 1, wireGuardData(9))
			for i := range int(sessionHandshakeLimit.burst) + 4 {
				r.deliver(now, socketAddr(client), encode(t, codec, Data, handshakeInitiation(byte(i))))
				if request, _ := read(t, upstream); !bytes.Equal(request, handshakeInitiation(byte(i))) {
					t.Fatalf("handshake %d was not forwarded", i)
				}
			}
		})
	}
}

// TestRelayOverCapCeilingDisplacesUnanswered (lead, item 6): when every
// over-cap slot is taken by never-answered newcomers of other keys (a v2
// multi-key replay feed), a key's rebinding device displaces the oldest of
// them instead of being refused.
func TestRelayOverCapCeilingDisplacesUnanswered(t *testing.T) {
	keyA, keyB := bytes.Repeat([]byte{1}, KeySize), bytes.Repeat([]byte{2}, KeySize)
	r, upstream := newTestRelay(t, RelayConfig{Keys: [][]byte{keyA, keyB}, MaxPeers: 8, MaxSessionsPerKey: 1,
		Version: Version2})
	codecA, codecB := testVersionCodec(t, 1, Version2), testVersionCodec(t, 2, Version2)
	now := time.Now()
	a, b, replay, rebound := localSocket(t), localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codecA, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, b, codecB, now, 2, wireGuardData(9))
	r.deliver(now.Add(time.Millisecond), socketAddr(replay), encode(t, codecA, Data, transportData(50, 0)))
	read(t, upstream)
	if r.overKey != 1 { // MaxPeers 8: one slot in all
		t.Fatalf("%d over-cap sessions", r.overKey)
	}
	r.deliver(now.Add(2*time.Millisecond), socketAddr(rebound), encode(t, codecB, Data, transportData(60, 0)))
	read(t, upstream)
	if r.peers[socketAddr(replay)] != nil || r.peers[socketAddr(rebound)] == nil || r.overKey != 1 {
		t.Fatal("key B's rebinding did not displace key A's never-answered newcomer")
	}
}

// TestRelayKeepaliveOnlyVictim (lead): over ten minutes of a keepalive-only
// idle client (client data every 25 s, never answered; a WireGuard handshake
// response every 120 s), the session stays answered at every step, so a
// newcomer from another address at each keepalive never ends it under
// MaxSessionsPerKey 1, and no sweep removes it.
func TestRelayKeepaliveOnlyVictim(t *testing.T) {
	for _, version := range []Version{Version3, Version2} {
		t.Run(fmt.Sprint("v", version), func(t *testing.T) {
			r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 1,
				Version: version, IdleTimeout: time.Minute})
			codec := testVersionCodec(t, 7, version)
			start := time.Now()
			victim := localSocket(t)
			confirmDevice(t, r, upstream, victim, codec, start, 1, wireGuardData(9))
			for step := 1; step <= 24; step++ { // 24 × 25 s = 10 min
				now := start.Add(time.Duration(step) * 25 * time.Second)
				if step%5 == 0 { // ~every 120 s: a rekey, answered with a handshake response
					r.peers[socketAddr(victim)].lastConfirmed.Store(now.UnixNano())
				}
				sendData(t, r, upstream, victim, codec, now, 1, uint64(step)) // the keepalive
				if !r.answered(now, r.peers[socketAddr(victim)]) {
					t.Fatalf("step %d: the idle victim counts as unanswered", step)
				}
				if version == Version2 {
					r.legacyData = newReplayCache(replayCapacity)
				}
				r.deliver(now, socketAddr(localSocket(t)), encode(t, codec, Data, transportData(uint32(100+step), 0)))
				drain(upstream)
				r.sweep(now.Add(unconfirmedPeerTTL)) // the newcomer, never answered, is swept
				if r.peers[socketAddr(victim)] == nil {
					t.Fatalf("step %d: the idle victim's session was ended", step)
				}
			}
		})
	}
}

// TestRelayDropsSplit: the raw UDP relay carries no Split piece (option C is
// HTTPS/3 only), whether it starts a session or arrives in one, even when the
// piece itself looks like a WireGuard message. Once validPayload accepts Split
// (hs's carrier commit) the envelope opens; it is still dropped because a
// Split payload's first four bytes, little-endian, are id | index<<16 |
// count<<24 with count 2, never a WireGuard message type (1 to 4).
func TestRelayDropsSplit(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	client, other := localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, client, codec, now, 1, wireGuardData(9))
	piece := AppendSplit(nil, 1, 0, transportData(1, 5))
	packet, err := codec.sealV3Size(ClientToServer, Split, piece, 256)
	if err != nil {
		t.Fatal(err)
	}
	r.deliver(now, socketAddr(client), packet)
	r.deliver(now, socketAddr(other), packet)
	expectSilence(t, upstream, "the raw relay forwarded a Split piece")
	if r.peers[socketAddr(other)] != nil {
		t.Fatal("a Split envelope started a session")
	}
}

// TestRelayForwardsOnlyData (lead): the raw relay forwards only Data to the
// upstream. A kind a lane enables later (here a test stand-in, kind 200),
// whose payload is a well-formed WireGuard initiation, is dropped both in a
// session and from a new address, and starts no session.
func TestRelayForwardsOnlyData(t *testing.T) {
	const kind Kind = 200
	testValidKind = kind
	t.Cleanup(func() { testValidKind = 0 })
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	client, other := localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, client, codec, now, 1, wireGuardData(9))
	for i, from := range []*net.UDPConn{client, other} {
		r.deliver(now, socketAddr(from), encode(t, codec, kind, handshakeInitiation(byte(i))))
	}
	expectSilence(t, upstream, "the raw relay forwarded a non-Data kind")
	if r.peers[socketAddr(other)] != nil {
		t.Fatal("a non-Data envelope started a session")
	}
}

// TestRelayRefusedNonceSpent (lead round 3, lead a): an initiation envelope the
// relay refused (no room) must not be admitted when replayed later, once room
// has freed: its nonce is spent at the refusal.
func TestRelayRefusedNonceSpent(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeers: 1})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	holder, client, replayer := localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, holder, codec, now, 1, wireGuardData(9))
	initiation := encode(t, codec, Data, handshakeInitiation(0x21))
	r.deliver(now, socketAddr(client), initiation)
	expectSilence(t, upstream, "an initiation was admitted with no room")
	r.remove(socketAddr(holder)) // room frees
	r.deliver(now.Add(time.Second), socketAddr(replayer), initiation)
	expectSilence(t, upstream, "a refused initiation was admitted when replayed")
	if r.peers[socketAddr(replayer)] != nil {
		t.Fatal("the replay of a refused initiation started a session")
	}
}

// TestRelaySettleRespectsMaxPeers (lead round 3, lead b): with MaxPeers filled
// by answered sessions of distinct keys at cap 1, an over-cap newcomer that
// settles (its key's old session idled out, or stopped being answered) never
// leaves the relay above MaxPeers.
func TestRelaySettleRespectsMaxPeers(t *testing.T) {
	const peers = 4
	keys := make([][]byte, peers)
	codecs := make([]*Codec, peers)
	for i := range keys {
		keys[i] = bytes.Repeat([]byte{byte(i + 1)}, KeySize)
		codecs[i] = testVersionCodec(t, byte(i+1), Version3)
	}
	r, upstream := newTestRelay(t, RelayConfig{Keys: keys, MaxPeers: peers, MaxSessionsPerKey: 1})
	now := time.Now()
	devices := make([]*net.UDPConn, peers)
	for i := range devices {
		devices[i] = localSocket(t)
		confirmDevice(t, r, upstream, devices[i], codecs[i], now, uint32(10+i), wireGuardData(9))
	}
	// Key 0 under-cap branch: its old session idles out, then the newcomer settles.
	over0 := localSocket(t)
	confirmDevice(t, r, upstream, over0, codecs[0], now.Add(time.Millisecond), 50, wireGuardData(9))
	if len(r.peers) != peers+1 || r.overKey != 1 {
		t.Fatalf("%d sessions, %d over the cap", len(r.peers), r.overKey)
	}
	r.remove(socketAddr(devices[0]))
	sendData(t, r, upstream, over0, codecs[0], now.Add(2*time.Millisecond), 50, 1)
	if len(r.peers) > peers || r.overKey != 0 {
		t.Fatalf("under-cap settle: %d sessions (MaxPeers %d), %d over the cap", len(r.peers), peers, r.overKey)
	}
	// Key 1 stale branch: its old session stops being answered.
	over1 := localSocket(t)
	confirmDevice(t, r, upstream, over1, codecs[1], now.Add(3*time.Millisecond), 60, wireGuardData(9))
	lapse(t, r, socketAddr(devices[1]), abandoned)
	sendData(t, r, upstream, over1, codecs[1], now.Add(4*time.Millisecond), 60, 1)
	if len(r.peers) > peers || r.overKey != 0 {
		t.Fatalf("stale settle: %d sessions (MaxPeers %d), %d over the cap", len(r.peers), peers, r.overKey)
	}
	// A further key's newcomer finds the relay full again and waits over the cap.
	over2 := localSocket(t)
	confirmDevice(t, r, upstream, over2, codecs[2], now.Add(5*time.Millisecond), 70, wireGuardData(9))
	if len(r.peers) != peers+1 || !r.peers[socketAddr(over2)].overKey {
		t.Fatal("the next newcomer was admitted as a settled session beyond MaxPeers")
	}
}

// TestRelayRefusedInitiationRetry (lead round 3, lead a): an initiation refused
// for want of room is refused again when replayed from the same address once
// room frees, while the client's honest retry (a new initiation, sealed anew,
// so a new nonce) is admitted.
func TestRelayRefusedInitiationRetry(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxPeers: 1})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	holder, client := localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, holder, codec, now, 1, wireGuardData(9))
	refused := encode(t, codec, Data, handshakeInitiation(0x31))
	r.deliver(now, socketAddr(client), refused)
	expectSilence(t, upstream, "an initiation was admitted with no room")
	r.remove(socketAddr(holder)) // room frees
	r.deliver(now.Add(time.Second), socketAddr(client), refused)
	expectSilence(t, upstream, "a refused initiation replayed from its own address was admitted")
	if r.peers[socketAddr(client)] != nil {
		t.Fatal("the replay started a session")
	}
	retry := encode(t, codec, Data, handshakeInitiation(0x32))
	r.deliver(now.Add(2*time.Second), socketAddr(client), retry)
	if request, _ := read(t, upstream); !bytes.Equal(request, handshakeInitiation(0x32)) {
		t.Fatal("the honest retry was not forwarded")
	}
	if r.peers[socketAddr(client)] == nil {
		t.Fatal("the honest retry got no session")
	}
}

// TestRelaySettleInvariantSequence (lead round 3, MAJOR 2): the reviewer's
// sequence. MaxPeers 16, cap 1, the relay full. Key 1 has a never-answered
// over-cap newcomer C'; key 0 rebinds (A' over the cap, answered); A's old
// socket idles out; a newcomer B of a key under its cap arrives with the relay
// at 16 settled sessions plus over-cap ones. B must not evict C' as a normal
// session, and A' settling must not leave more than MaxPeers settled sessions.
func TestRelaySettleInvariantSequence(t *testing.T) {
	const peers = 16
	keys := make([][]byte, peers+1)
	codecs := make([]*Codec, peers+1)
	for i := range keys {
		keys[i] = bytes.Repeat([]byte{byte(i + 1)}, KeySize)
		codecs[i] = testVersionCodec(t, byte(i+1), Version3)
	}
	r, upstream := newTestRelay(t, RelayConfig{Keys: keys[:peers+1], MaxPeers: peers, MaxSessionsPerKey: 1})
	now := time.Now()
	devices := make([]*net.UDPConn, peers)
	for i := range devices {
		devices[i] = localSocket(t)
		confirmDevice(t, r, upstream, devices[i], codecs[i], now, uint32(10+i), wireGuardData(9))
	}
	settledWithin := func(step string) {
		t.Helper()
		if len(r.peers)-r.overKey > peers {
			t.Fatalf("%s: %d settled sessions, MaxPeers %d", step, len(r.peers)-r.overKey, peers)
		}
	}
	cPrime := localSocket(t) // key 1, never answered
	r.deliver(now.Add(time.Millisecond), socketAddr(cPrime), encode(t, codecs[1], Data, transportData(50, 0)))
	read(t, upstream)
	aPrime := localSocket(t) // key 0 rebinds, answered
	confirmDevice(t, r, upstream, aPrime, codecs[0], now.Add(2*time.Millisecond), 60, wireGuardData(9))
	r.remove(socketAddr(devices[0])) // A's old socket idles out
	settledWithin("after A idled out")
	bNew := localSocket(t) // key 16: under its cap
	r.deliver(now.Add(3*time.Millisecond), socketAddr(bNew), encode(t, codecs[peers], Data, transportData(70, 0)))
	drain(upstream)
	settledWithin("after B arrived")
	if r.peers[socketAddr(cPrime)] == nil && r.peers[socketAddr(bNew)] != nil && !r.peers[socketAddr(bNew)].overKey {
		t.Fatal("B evicted the over-cap C' as a normal session and was admitted as a settled one")
	}
	r.sweep(now.Add(4 * time.Millisecond))
	settledWithin("after A' settled")
}

// TestRelayCeilingSparesAnsweredOverCap (lead round 3, minor 6): with the
// over-cap ceiling reached by an answered over-cap session, a never-answered
// newcomer of another key cannot displace it.
func TestRelayCeilingSparesAnsweredOverCap(t *testing.T) {
	keyA, keyB := bytes.Repeat([]byte{1}, KeySize), bytes.Repeat([]byte{2}, KeySize)
	r, upstream := newTestRelay(t, RelayConfig{Keys: [][]byte{keyA, keyB}, MaxPeers: 8, MaxSessionsPerKey: 1})
	codecA, codecB := testVersionCodec(t, 1, Version3), testVersionCodec(t, 2, Version3)
	now := time.Now()
	a, b, overA, newB := localSocket(t), localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codecA, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, b, codecB, now, 2, wireGuardData(9))
	confirmDevice(t, r, upstream, overA, codecA, now.Add(time.Millisecond), 3, wireGuardData(9)) // answered, ceiling 1
	r.deliver(now.Add(2*time.Millisecond), socketAddr(newB), encode(t, codecB, Data, transportData(4, 0)))
	expectSilence(t, upstream, "a newcomer was admitted over a full ceiling of answered sessions")
	if r.peers[socketAddr(overA)] == nil || r.peers[socketAddr(newB)] != nil {
		t.Fatal("a never-answered newcomer displaced another key's answered over-cap session")
	}
}

// TestAnsweredWindowCoversServerRekey (lead round 3, minor 6): a server-initiated
// rekey answers an idle client only every ~165-190 s, so the window must be at
// least 200 s.
func TestAnsweredWindowCoversServerRekey(t *testing.T) {
	if answeredWindow < 200*time.Second {
		t.Fatalf("answeredWindow %v is shorter than a server rekey cycle", answeredWindow)
	}
}

// TestRelayDoubleMove (R1): a device of a capped key that moves twice in quick
// succession (A → A' → A”) gets a path each time: A' is answered and waits
// over the cap, A” is admitted at once although A and A' are still answered.
func TestRelayDoubleMove(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), MaxSessionsPerKey: 1,
		IdleTimeout: time.Minute})
	codec := testVersionCodec(t, 7, Version3)
	now := time.Now()
	a, a1, a2 := localSocket(t), localSocket(t), localSocket(t)
	confirmDevice(t, r, upstream, a, codec, now, 1, wireGuardData(9))
	confirmDevice(t, r, upstream, a1, codec, now.Add(time.Second), 2, wireGuardData(9))
	confirmDevice(t, r, upstream, a2, codec, now.Add(30*time.Second), 3, wireGuardData(9))
	if p := r.peers[socketAddr(a2)]; p == nil || !p.overKey {
		t.Fatal("the second move got no path")
	}
}
