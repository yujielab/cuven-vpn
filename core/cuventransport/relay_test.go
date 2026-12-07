package cuventransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestRelayAuthenticatedTrafficAndPeerLimit(t *testing.T) {
	t.Run("v1", func(t *testing.T) { testRelayTraffic(t, Version1) })
	t.Run("v2", func(t *testing.T) { testRelayTraffic(t, Version2) })
	t.Run("v3", func(t *testing.T) { testRelayTraffic(t, Version3) })
}

func testRelayTraffic(t *testing.T, version Version) {
	t.Helper()
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{
		Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream), MaxPeers: 2, Version: version,
	})
	a, b, c := localSocket(t), localSocket(t), localSocket(t)
	codec, other := testVersionCodec(t, 7, version), testVersionCodec(t, 8, version)
	token := bytes.Repeat([]byte{3}, TokenSize)
	write(t, c, remote, encode(t, codec, Probe, token))
	ack, _ := read(t, c)
	kind, payload, err := codec.Open(ServerToClient, ack)
	if err != nil || kind != ProbeAck || !bytes.Equal(payload, token) {
		t.Fatalf("relay sent invalid ProbeAck; kind %v, error %v", kind, err)
	}

	packetA := wireGuardData(0xaa)
	packetB := wireGuardData(0xbb)
	write(t, a, remote, encode(t, other, Data, packetB))
	sealedA := encode(t, codec, Data, packetA)
	write(t, a, remote, sealedA)
	request, peerA := read(t, upstream)
	if !bytes.Equal(request, packetA) {
		t.Fatal("relay forwarded a packet with a different key")
	}
	write(t, upstream, peerA, packetB)
	response, _ := read(t, a)
	kind, payload, err = codec.Open(ServerToClient, response)
	if err != nil || kind != Data || !bytes.Equal(payload, packetB) {
		t.Fatalf("relay sent invalid wrapped upstream data; kind %v, error %v", kind, err)
	}

	write(t, b, remote, sealedA)
	write(t, b, remote, encode(t, codec, Data, packetB))
	request, peerB := read(t, upstream)
	if !bytes.Equal(request, packetB) || peerB == peerA {
		t.Fatal("relay accepted a replay on another address or merged unrelated addresses")
	}
	// Confirm b, so the relay has no unconfirmed session to evict.
	write(t, upstream, peerB, packetA)
	read(t, b)
	write(t, c, remote, encode(t, codec, Data, wireGuardData(0xcc)))
	expectSilence(t, upstream, "relay admitted an address above its peer limit")
}

// TestRelayRejectsReplayedProbe is the regression test for the audit finding
// that a probe captured on the wire could be replayed from any address,
// forever, and was answered every time with an ACK of the same size.
func TestRelayRejectsReplayedProbe(t *testing.T) {
	for _, version := range []Version{Version1, Version2, Version3} {
		upstream := localSocket(t)
		remote := startRelay(t, RelayConfig{
			Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream), Version: version,
		})
		client, censor := localSocket(t), localSocket(t)
		codec := testVersionCodec(t, 7, version)
		captured := encode(t, codec, Probe, bytes.Repeat([]byte{3}, TokenSize))
		write(t, client, remote, captured)
		if _, _, err := codec.Open(ServerToClient, readPacket(t, client)); err != nil {
			t.Fatalf("v%d: first probe was not answered: %v", version, err)
		}
		for range 3 {
			write(t, censor, remote, captured) // Byte-identical replay from another address.
			write(t, client, remote, captured) // And from the original address.
		}
		expectSilence(t, censor, "relay answered a replayed probe from another address")
		expectSilence(t, client, "relay answered a replayed probe from the original address")
		write(t, client, remote, encode(t, codec, Probe, bytes.Repeat([]byte{3}, TokenSize)))
		if _, _, err := codec.Open(ServerToClient, readPacket(t, client)); err != nil {
			t.Fatalf("v%d: a new probe with the same token was not answered: %v", version, err)
		}
	}
}

func TestRelayRejectsStaleProbe(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
	client := localSocket(t)
	for _, offset := range []time.Duration{-MaxClockSkew - 5*time.Second, MaxClockSkew + 5*time.Second} {
		codec := testVersionCodec(t, 7, Version3)
		sent := time.Now().Add(offset)
		codec.now = func() time.Time { return sent }
		write(t, client, remote, encode(t, codec, Probe, bytes.Repeat([]byte{3}, TokenSize)))
	}
	expectSilence(t, client, "relay answered a probe with a stale or future timestamp")
}

type sizedPolicy int

func (p sizedPolicy) TargetSize(Direction, Kind, int, int) int { return int(p) }

func TestRelayProbeAckSizeDoesNotMirrorProbe(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
	client := localSocket(t)
	for _, size := range []int{96, 128, 700, 1000, MaxDatagramSize} {
		codec := testVersionCodec(t, 7, Version3).WithSizePolicy(sizedPolicy(size))
		for range 4 {
			probe := encode(t, codec, Probe, bytes.Repeat([]byte{3}, TokenSize))
			if len(probe) != size {
				t.Fatalf("probe length %d, want %d", len(probe), size)
			}
			write(t, client, remote, probe)
			ack := readPacket(t, client)
			if _, _, err := codec.Open(ServerToClient, ack); err != nil {
				t.Fatal(err)
			}
			if len(ack) != 96 && len(ack) != 128 {
				t.Fatalf("ACK length %d for a %d-byte probe, want an independent 96 or 128", len(ack), size)
			}
		}
	}

	// Version 2 ACKs no longer copy the probe length either.
	legacy := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream), Version: Version2})
	codec := testVersionCodec(t, 7, Version2)
	differs := false
	for range 20 {
		probe := encode(t, codec, Probe, bytes.Repeat([]byte{3}, TokenSize))
		write(t, client, legacy, probe)
		differs = differs || len(readPacket(t, client)) != len(probe)
	}
	if !differs {
		t.Fatal("v2 ACK length always matched the probe length")
	}
}

func TestRelayRejectsAgedAndReplayedNewPeerData(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
	a, b, censor := localSocket(t), localSocket(t), localSocket(t)
	for _, offset := range []time.Duration{-MaxClockSkew - 5*time.Second, MaxClockSkew + 5*time.Second, -24 * time.Hour} {
		aged := testVersionCodec(t, 7, Version3)
		sent := time.Now().Add(offset)
		aged.now = func() time.Time { return sent }
		write(t, a, remote, encode(t, aged, Data, wireGuardData(0x11)))
	}
	expectSilence(t, upstream, "relay forwarded data with a stale or future timestamp")

	codec := testVersionCodec(t, 7, Version3)
	first := encode(t, codec, Data, wireGuardData(0x22))
	write(t, a, remote, first)
	if request, _ := read(t, upstream); !bytes.Equal(request, wireGuardData(0x22)) {
		t.Fatal("relay did not forward fresh data")
	}
	write(t, censor, remote, first)
	write(t, b, remote, first)
	expectSilence(t, upstream, "relay created a session from a replayed envelope")
	write(t, b, remote, encode(t, codec, Data, wireGuardData(0x33)))
	if request, _ := read(t, upstream); !bytes.Equal(request, wireGuardData(0x33)) {
		t.Fatal("relay rejected fresh data from a new address")
	}
}

func TestRelayEvictsUnconfirmedPeers(t *testing.T) {
	t.Run("after timeout", func(t *testing.T) {
		setRelayTimers(t, 300*time.Millisecond, 50*time.Millisecond)
		upstream := localSocket(t)
		remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
		a, b := localSocket(t), localSocket(t)
		codec := testVersionCodec(t, 7, Version3)
		write(t, a, remote, encode(t, codec, Data, wireGuardData(1)))
		_, unanswered := read(t, upstream)
		write(t, b, remote, encode(t, codec, Data, wireGuardData(2)))
		_, answered := read(t, upstream)
		write(t, upstream, answered, wireGuardData(3))
		read(t, b)
		time.Sleep(600 * time.Millisecond)
		write(t, a, remote, encode(t, codec, Data, wireGuardData(4)))
		write(t, b, remote, encode(t, codec, Data, wireGuardData(5)))
		got := make(map[byte]netip.AddrPort)
		for range 2 {
			request, from := read(t, upstream)
			got[request[len(request)-1]] = from
		}
		if got[4] == unanswered || got[4] == (netip.AddrPort{}) {
			t.Fatal("unconfirmed session survived its timeout")
		}
		if got[5] != answered {
			t.Fatal("confirmed session was evicted")
		}
	})
	t.Run("at peer limit", func(t *testing.T) {
		upstream := localSocket(t)
		remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream), MaxPeers: 1})
		a, b, c := localSocket(t), localSocket(t), localSocket(t)
		codec := testVersionCodec(t, 7, Version3)
		write(t, a, remote, encode(t, codec, Data, wireGuardData(1)))
		_, peerA := read(t, upstream)
		write(t, b, remote, encode(t, codec, Data, wireGuardData(2)))
		request, peerB := read(t, upstream)
		if !bytes.Equal(request, wireGuardData(2)) || peerB == peerA {
			t.Fatal("unconfirmed session was not evicted for a new one")
		}
		write(t, upstream, peerB, wireGuardData(3))
		read(t, b)
		write(t, c, remote, encode(t, codec, Data, wireGuardData(4)))
		expectSilence(t, upstream, "a confirmed session was evicted at the peer limit")
		write(t, b, remote, encode(t, codec, Data, wireGuardData(5)))
		if _, from := read(t, upstream); from != peerB {
			t.Fatal("confirmed session stopped working")
		}
	})
}

func TestRelayPerIPLimit(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{
		Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream), MaxPeers: 8, MaxPeersPerIP: 1,
	})
	a, b, c := localSocket(t), localSocket(t), localSocket(t)
	codec := testVersionCodec(t, 7, Version3)
	write(t, a, remote, encode(t, codec, Data, wireGuardData(1)))
	_, peerA := read(t, upstream)
	// An unconfirmed session of the same IP gives way to a new one.
	write(t, b, remote, encode(t, codec, Data, wireGuardData(2)))
	_, peerB := read(t, upstream)
	if peerB == peerA {
		t.Fatal("relay merged two addresses")
	}
	write(t, upstream, peerB, wireGuardData(3))
	read(t, b)
	// B is confirmed, so it no longer counts against the per-IP limit (PROBE-D):
	// a second device behind the same address gets a session.
	write(t, c, remote, encode(t, codec, Data, wireGuardData(4)))
	if request, peerC := read(t, upstream); !bytes.Equal(request, wireGuardData(4)) || peerC == peerB {
		t.Fatal("a confirmed session blocked another device behind its address")
	}

	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skipf("second loopback address unavailable: %v", err)
	}
	defer other.Close()
	write(t, other, remote, encode(t, codec, Data, wireGuardData(5)))
	if request, _ := read(t, upstream); !bytes.Equal(request, wireGuardData(5)) {
		t.Fatal("per-IP limit blocked another IP")
	}
}

func TestRelayMultipleKeys(t *testing.T) {
	upstream := localSocket(t)
	key1, key2 := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{9}, KeySize)
	remote := startRelay(t, RelayConfig{Key: key1, Keys: [][]byte{key2, key1}, Upstream: socketAddr(upstream)})
	codec1, codec2 := testVersionCodec(t, 7, Version3), testVersionCodec(t, 9, Version3)
	revoked := testVersionCodec(t, 8, Version3)
	a, b := localSocket(t), localSocket(t)

	write(t, b, remote, encode(t, codec2, Probe, bytes.Repeat([]byte{4}, TokenSize)))
	if kind, _, err := codec2.Open(ServerToClient, readPacket(t, b)); err != nil || kind != ProbeAck {
		t.Fatal("probe with the second key was not answered with that key")
	}
	write(t, a, remote, encode(t, revoked, Data, wireGuardData(0)))
	expectSilence(t, upstream, "relay accepted an unconfigured key")

	write(t, a, remote, encode(t, codec1, Data, wireGuardData(1)))
	_, peerA := read(t, upstream)
	write(t, b, remote, encode(t, codec2, Data, wireGuardData(2)))
	_, peerB := read(t, upstream)
	write(t, upstream, peerA, wireGuardData(3))
	write(t, upstream, peerB, wireGuardData(4))
	for _, test := range []struct {
		socket      *net.UDPConn
		codec, peer *Codec
		want        byte
	}{{a, codec1, codec2, 3}, {b, codec2, codec1, 4}} {
		response := readPacket(t, test.socket)
		if _, payload, err := test.codec.Open(ServerToClient, response); err != nil || payload[len(payload)-1] != test.want {
			t.Fatal("relay replied with the wrong session key")
		}
		if _, _, err := test.peer.Open(ServerToClient, response); err == nil {
			t.Fatal("reply opened with another client's key")
		}
	}
	// A session keeps its key.
	write(t, a, remote, encode(t, codec2, Data, wireGuardData(5)))
	expectSilence(t, upstream, "relay accepted another key for an existing session")
}

func TestRelayConfigValidation(t *testing.T) {
	upstream := netip.MustParseAddrPort("127.0.0.1:51820")
	key := bytes.Repeat([]byte{7}, KeySize)
	many := make([][]byte, maxRelayKeys+1)
	for i := range many {
		many[i] = bytes.Repeat([]byte{byte(i + 1)}, KeySize)
	}
	for name, cfg := range map[string]RelayConfig{
		"no key":          {Upstream: upstream},
		"zero key":        {Key: make([]byte, KeySize), Upstream: upstream},
		"short key":       {Keys: [][]byte{key[:16]}, Upstream: upstream},
		"too many keys":   {Keys: many, Upstream: upstream},
		"public upstream": {Key: key, Upstream: netip.MustParseAddrPort("192.0.2.1:51820")},
		"per-IP negative": {Key: key, Upstream: upstream, MaxPeersPerIP: -1},
		"bad version":     {Key: key, Upstream: upstream, Version: 4},
	} {
		if err := ServeRelay(t.Context(), localSocket(t), cfg); err == nil {
			t.Errorf("%s: accepted invalid configuration", name)
		}
	}
	cfg := RelayConfig{Key: bytes.Repeat([]byte{0xee}, KeySize), Keys: many[:maxRelayKeys-1], Upstream: upstream}
	keys, err := applyRelayDefaults(&cfg)
	if err != nil || len(keys) != maxRelayKeys || cfg.Version != Version3 || cfg.MaxPeersPerIP != defaultMaxPeersPerIP {
		t.Fatalf("defaults: %d keys, version %d, per-IP %d, %v", len(keys), cfg.Version, cfg.MaxPeersPerIP, err)
	}
	cfg = RelayConfig{Key: key, Keys: [][]byte{bytes.Clone(key), key}, Upstream: upstream}
	if keys, err := applyRelayDefaults(&cfg); err != nil || len(keys) != 1 {
		t.Fatal("duplicate keys were not merged")
	}
}

func TestFreshnessCacheRetention(t *testing.T) {
	period := freshNoncePeriod
	start := time.Now()
	nonce := func(value byte) []byte { return bytes.Repeat([]byte{value}, v3NonceSize) }
	cache := newFreshnessCache(3)
	if !cache.add(start, nonce(1)) || cache.add(start, nonce(1)) {
		t.Fatal("cache did not reject an immediate duplicate")
	}
	// A nonce is kept for at least one period after it was added.
	for _, at := range []time.Duration{time.Second, period / 2, period - time.Second, period - time.Millisecond} {
		if cache.add(start.Add(at), nonce(1)) || !cache.contains(start.Add(at), nonce(1)) {
			t.Fatalf("cache forgot a nonce after %v", at)
		}
	}
	// Nonces inserted late in a generation survive the next full period.
	late := start.Add(2*period - time.Second)
	if !cache.add(late, nonce(2)) {
		t.Fatal("cache rejected a new nonce")
	}
	for _, at := range []time.Duration{time.Second, period - time.Second, period - time.Millisecond} {
		if cache.add(late.Add(at), nonce(2)) {
			t.Fatalf("cache forgot a late nonce after %v", at)
		}
	}
	if !cache.add(start.Add(10*period), nonce(1)) {
		t.Fatal("cache never expired a nonce")
	}

	full := newFreshnessCache(2)
	late = start.Add(period - time.Second)
	if !full.add(start, nonce(1)) || !full.add(late, nonce(2)) || full.add(late, nonce(3)) {
		t.Fatal("full cache did not fail closed")
	}
	if len(full.current.nonces) > 2 {
		t.Fatal("cache grew over its limit")
	}
	if !full.add(start.Add(period), nonce(3)) || full.add(start.Add(period), nonce(1)) {
		t.Fatal("cache did not rotate generations")
	}
	if !full.add(late.Add(period), nonce(4)) || full.add(start.Add(2*period), nonce(3)) || !full.add(start.Add(2*period), nonce(2)) {
		t.Fatal("cache did not forget a generation one period after its newest nonce")
	}
}

// TestFreshnessCacheCoversWholeSecondTimestamps is the regression test for a
// replay that was still fresh, by up to a second, after the cache had dropped
// its nonce: whole-second timestamps keep an envelope fresh until just before
// arrival + 2*MaxClockSkew + 1 s.
func TestFreshnessCacheCoversWholeSecondTimestamps(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	sender, _ := NewCodecVersion(key, Version3)
	receiver, _ := NewCodecVersion(key, Version3)
	for _, fraction := range []time.Duration{0, time.Millisecond, 500 * time.Millisecond, 999 * time.Millisecond} {
		base := time.Unix(1_000_000, int64(fraction))
		for _, generationAge := range []time.Duration{0, time.Second, freshNoncePeriod - 100*time.Millisecond, freshNoncePeriod - time.Millisecond} {
			cache := newFreshnessCache(1 << 10)
			cache.add(base, bytes.Repeat([]byte{1}, v3NonceSize)) // Starts the generation.
			arrival := base.Add(generationAge)
			clientClock := arrival.Add(MaxClockSkew) // The largest accepted skew.
			sender.now = func() time.Time { return clientClock }
			packet, err := sender.Seal(ClientToServer, Probe, bytes.Repeat([]byte{3}, TokenSize))
			if err != nil {
				t.Fatal(err)
			}
			receiver.now = func() time.Time { return arrival }
			if _, _, err := receiver.Open(ClientToServer, packet); err != nil || !cache.add(arrival, receiver.nonce(packet)) {
				t.Fatal("original envelope rejected")
			}
			// Other traffic rotates the cache as often as it can.
			for step := arrival; step.Before(arrival.Add(2 * freshNoncePeriod)); step = step.Add(50 * time.Millisecond) {
				cache.add(step, nonceAt(step))
				receiver.now = func() time.Time { return step }
				_, _, openErr := receiver.Open(ClientToServer, packet)
				if openErr == nil && !cache.contains(step, receiver.nonce(packet)) {
					t.Fatalf("generation +%v at .%03d s: replay %v after arrival is fresh and forgotten",
						generationAge, fraction/time.Millisecond, step.Sub(arrival))
				}
			}
		}
	}
}

func nonceAt(at time.Time) []byte {
	nonce := make([]byte, v3NonceSize)
	binary.BigEndian.PutUint64(nonce, uint64(at.UnixNano()))
	nonce[8] = 0xff
	return nonce
}

// TestFreshnessCacheWallClockStepBack checks that a nonce stays remembered
// while a wall clock that was set back can still find its envelope fresh.
func TestFreshnessCacheWallClockStepBack(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	sender, _ := NewCodecVersion(key, Version3)
	receiver, _ := NewCodecVersion(key, Version3)
	for _, step := range []time.Duration{30 * time.Second, MaxClockSkew, 2 * MaxClockSkew} {
		start := time.Unix(1_000_000, 0) // Stands for the monotonic clock.
		var offset time.Duration         // Wall clock minus monotonic clock.
		cache := newFreshnessCache(1 << 10)
		cache.wall = func(t time.Time) time.Time { return t.Add(offset) }
		sender.now = func() time.Time { return start.Add(MaxClockSkew) }
		packet, err := sender.Seal(ClientToServer, Probe, bytes.Repeat([]byte{3}, TokenSize))
		if err != nil {
			t.Fatal(err)
		}
		if !cache.add(start, receiver.nonce(packet)) {
			t.Fatal("original nonce rejected")
		}
		for at := time.Duration(0); at < freshNoncePeriod+freshNonceMaxHold+time.Minute; at += 250 * time.Millisecond {
			if at >= 10*time.Second {
				offset = -step // The wall clock was set back ten seconds in.
			}
			now := start.Add(at)
			if at >= freshNoncePeriod {
				// Traffic after the first rotation, so the generation of
				// the nonce holds nothing newer that would extend its life.
				cache.add(now, nonceAt(now))
			}
			receiver.now = func() time.Time { return cache.wall(now) }
			if _, _, err := receiver.Open(ClientToServer, packet); err == nil && !cache.contains(now, receiver.nonce(packet)) {
				t.Fatalf("step back %v: replay at +%v is fresh and forgotten", step, at)
			}
		}
		if cache.contains(start.Add(2*(freshNoncePeriod+freshNonceMaxHold)), receiver.nonce(packet)) {
			t.Fatalf("step back %v: nonce was never forgotten", step)
		}
	}
}

func TestRelayReplayCacheBound(t *testing.T) {
	cache := newReplayCache(2)
	makeNonce := func(value byte) []byte { return bytes.Repeat([]byte{value}, len(packetNonce{})) }
	a, b, c := makeNonce(1), makeNonce(2), makeNonce(3)
	if !cache.add(a) || !cache.add(b) || cache.add(a) || !cache.add(c) || cache.add(b) || !cache.add(a) {
		t.Fatal("replay cache did not keep only the two most recent distinct nonces")
	}
	if len(cache.seen) != 2 || len(cache.ring) != 2 {
		t.Fatal("replay cache grew over its capacity")
	}
}

func TestIPBucket(t *testing.T) {
	for _, test := range []struct{ in, want string }{
		{"192.0.2.7", "192.0.2.7"},
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"},
		{"2001:db8:1:2:ffff::1", "2001:db8:1:2::"},
	} {
		if got := ipBucket(netip.MustParseAddr(test.in)); got != netip.MustParseAddr(test.want) {
			t.Errorf("ipBucket(%s) = %s, want %s", test.in, got, test.want)
		}
	}
}

func setRelayTimers(t *testing.T, ttl, sweep time.Duration) {
	t.Helper()
	oldTTL, oldSweep := unconfirmedPeerTTL, relaySweepInterval
	unconfirmedPeerTTL, relaySweepInterval = ttl, sweep
	t.Cleanup(func() { unconfirmedPeerTTL, relaySweepInterval = oldTTL, oldSweep })
}

// startRelay runs a raw UDP relay until the test ends.
func startRelay(t *testing.T, cfg RelayConfig) netip.AddrPort {
	t.Helper()
	listener := localSocket(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- ServeRelay(ctx, listener, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("relay did not stop after cancel")
		}
	})
	return socketAddr(listener)
}

func socketAddr(socket *net.UDPConn) netip.AddrPort {
	return socket.LocalAddr().(*net.UDPAddr).AddrPort()
}

func localSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	return socket
}

func wireGuardData(value byte) []byte {
	data := bytes.Repeat([]byte{value}, 32)
	copy(data, []byte{4, 0, 0, 0})
	return data
}

func encode(t *testing.T, codec *Codec, kind Kind, plain []byte) []byte {
	t.Helper()
	data, err := codec.Seal(ClientToServer, kind, plain)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, socket *net.UDPConn, remote netip.AddrPort, data []byte) {
	t.Helper()
	if _, err := socket.WriteToUDPAddrPort(data, remote); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, socket *net.UDPConn) ([]byte, netip.AddrPort) {
	t.Helper()
	if err := socket.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [MaxDatagramSize]byte
	n, remote, err := socket.ReadFromUDPAddrPort(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	return slices.Clone(buf[:n]), remote
}

func readPacket(t *testing.T, socket *net.UDPConn) []byte {
	t.Helper()
	packet, _ := read(t, socket)
	return packet
}

func expectSilence(t *testing.T, socket *net.UDPConn, message string) {
	t.Helper()
	if err := socket.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [MaxDatagramSize]byte
	if _, _, err := socket.ReadFromUDPAddrPort(buf[:]); err == nil {
		t.Fatal(message)
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}
