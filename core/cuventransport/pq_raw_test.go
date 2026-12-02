package cuventransport

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
)

func pqStatic(t *testing.T, b byte) *Codec {
	t.Helper()
	c, err := NewCodec(bytes.Repeat([]byte{b}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// pqExchange runs one exchange through sealed envelopes of the static codecs and returns both session codecs.
func pqExchange(t *testing.T, client, relay *Codec) (*Codec, *Codec) {
	t.Helper()
	init, err := NewPQInitiator()
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	for _, fragment := range init.Fragments() {
		packet, err := client.SealLimit(ClientToServer, PQInit, fragment, PQInitWire)
		if err != nil {
			t.Fatal(err)
		}
		if len(packet) != PQInitWire || len(packet) > 1232 {
			t.Fatalf("PQInit fragment envelope %d bytes", len(packet))
		}
		kind, part, err := relay.Open(ClientToServer, packet)
		if err != nil || kind != PQInit || part[0] != fragment[0] {
			t.Fatalf("relay opened %v, %v", kind, err)
		}
		payload = append(payload, part[1:]...)
	}
	ack, relaySession, err := RespondPQ(relay, payload)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := relay.Seal(ServerToClient, PQAck, ack)
	if err != nil {
		t.Fatal(err)
	}
	kind, payload, err := client.Open(ServerToClient, packet)
	if err != nil || kind != PQAck {
		t.Fatalf("client opened %v, %v", kind, err)
	}
	clientSession, err := init.Finish(client, payload)
	if err != nil {
		t.Fatal(err)
	}
	return clientSession, relaySession
}

func TestPQExchange(t *testing.T) {
	static := pqStatic(t, 9)
	client, relay := pqExchange(t, static, static)
	if !client.PQSession() || !relay.PQSession() || static.PQSession() {
		t.Fatal("session flags")
	}
	for _, d := range []Direction{ClientToServer, ServerToClient} {
		sender, receiver := client, relay
		if d == ServerToClient {
			sender, receiver = relay, client
		}
		packet, err := sender.Seal(d, Data, wireGuardFrame())
		if err != nil {
			t.Fatal(err)
		}
		if kind, payload, err := receiver.Open(d, packet); err != nil || kind != Data || !bytes.Equal(payload, wireGuardFrame()) {
			t.Fatalf("direction %d: %v %v", d, kind, err)
		}
		// The static key cannot open session envelopes: the session key is new.
		if _, _, err := static.Open(d, packet); err == nil {
			t.Fatalf("direction %d: the static codec opened a session envelope", d)
		}
	}
	// Two exchanges give two different keys.
	again, _ := pqExchange(t, static, static)
	packet, _ := again.Seal(ClientToServer, Data, wireGuardFrame())
	if _, _, err := relay.Open(ClientToServer, packet); err == nil {
		t.Fatal("two exchanges share a key")
	}
	// A session codec starts no exchange of its own.
	if _, _, err := RespondPQ(relay, make([]byte, PQInitSize)); err == nil {
		t.Fatal("a session codec answered PQInit")
	}
}

func wireGuardFrame() []byte {
	frame := make([]byte, 32)
	frame[0] = 4
	return frame
}

// TestPQExchangeNeedsTheSameRelayKey: a PQAck from a holder of another key does not complete the exchange, and the
// session keys differ, because the relay key is part of the combiner.
func TestPQExchangeNeedsTheSameRelayKey(t *testing.T) {
	a, b := pqStatic(t, 1), pqStatic(t, 2)
	init, _ := NewPQInitiator()
	ack, relaySession, err := RespondPQ(b, init.Payload())
	if err != nil {
		t.Fatal(err)
	}
	clientSession, err := init.Finish(a, ack)
	if err != nil {
		t.Fatal(err)
	}
	packet, _ := clientSession.Seal(ClientToServer, Data, wireGuardFrame())
	if _, _, err := relaySession.Open(ClientToServer, packet); err == nil {
		t.Fatal("different relay keys gave one session key")
	}
}

// TestPQAckEcho: an ack for another PQInit is not taken, and does not use up the initiator.
func TestPQAckEcho(t *testing.T) {
	static := pqStatic(t, 3)
	mine, other := func() (*PQInitiator, *PQInitiator) { a, _ := NewPQInitiator(); b, _ := NewPQInitiator(); return a, b }()
	foreign, _, _ := RespondPQ(static, other.Payload())
	if mine.Answers(foreign) {
		t.Fatal("an ack for another PQInit answers")
	}
	if _, err := mine.Finish(static, foreign); err == nil {
		t.Fatal("Finish took an ack for another PQInit")
	}
	ack, _, _ := RespondPQ(static, mine.Payload())
	if !mine.Answers(ack) {
		t.Fatal("own ack refused")
	}
	if _, err := mine.Finish(static, ack); err != nil {
		t.Fatal(err)
	}
}

func TestPQFinishRejects(t *testing.T) {
	static := pqStatic(t, 3)
	init, _ := NewPQInitiator()
	ack, _, err := RespondPQ(static, init.Payload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := init.Finish(static, ack[:len(ack)-1]); err == nil {
		t.Fatal("short ack accepted")
	}
	if _, err := init.Finish(static, ack); err != nil {
		t.Fatal(err)
	}
	if _, err := init.Finish(static, ack); err == nil {
		t.Fatal("Finish ran twice")
	}
	fresh, _ := NewPQInitiator()
	zeroX := bytes.Clone(ack)
	copy(zeroX, ack[:pqEchoSize])
	clear(zeroX[pqEchoSize : pqEchoSize+32]) // An all-zero X25519 point gives an all-zero shared secret.
	zeroX, _, _ = RespondPQ(static, fresh.Payload())
	clear(zeroX[pqEchoSize : pqEchoSize+32])
	if _, err := fresh.Finish(static, zeroX); err == nil {
		t.Fatal("low-order X25519 point accepted")
	}
	bad := bytes.Clone(init.Payload())
	clear(bad[:32])
	if _, _, err := RespondPQ(static, bad); err == nil {
		t.Fatal("relay accepted a low-order X25519 point")
	}
	if _, _, err := RespondPQ(static, init.Payload()[:PQInitSize-1]); err == nil {
		t.Fatal("relay accepted a short PQInit")
	}
	// A tampered ciphertext gives a different key (ML-KEM's implicit rejection), never an error that leaks.
	other, _ := NewPQInitiator()
	ack2, relaySession, _ := RespondPQ(static, other.Payload())
	tampered := bytes.Clone(ack2)
	tampered[100] ^= 1
	clientSession, err := other.Finish(static, tampered)
	if err != nil {
		t.Fatal(err)
	}
	packet, _ := clientSession.Seal(ClientToServer, Data, wireGuardFrame())
	if _, _, err := relaySession.Open(ClientToServer, packet); err == nil {
		t.Fatal("a tampered ciphertext gave the relay's key")
	}
}

// TestPQKindsRules: exact sizes and directions, version 3 only.
func TestPQKindsRules(t *testing.T) {
	key := bytes.Repeat([]byte{4}, KeySize)
	for _, version := range []Version{Version1, Version2} {
		codec, _ := NewCodecVersion(key, version)
		if _, err := codec.Seal(ClientToServer, PQInit, make([]byte, PQInitFragmentSize)); err == nil {
			t.Fatalf("version %d sealed PQInit", version)
		}
	}
	codec := pqStatic(t, 4)
	for _, c := range []struct {
		d    Direction
		kind Kind
		size int
		ok   bool
	}{
		{ClientToServer, PQInit, PQInitFragmentSize, true},
		{ServerToClient, PQInit, PQInitFragmentSize, false},
		{ClientToServer, PQInit, PQInitSize, false},
		{ClientToServer, PQInit, PQInitFragmentSize - 1, false},
		{ServerToClient, PQAck, PQAckSize, true},
		{ClientToServer, PQAck, PQAckSize, false},
		{ServerToClient, PQAck, PQAckSize + 1, false},
	} {
		_, err := codec.Seal(c.d, c.kind, make([]byte, c.size))
		if (err == nil) != c.ok {
			t.Fatalf("%+v: %v", c, err)
		}
		if !c.ok && c.size <= MaxPayloadSize {
			// An authentic envelope breaking the rule is refused on open as well.
			packet, err := codec.sealV3Size(c.d, c.kind, make([]byte, c.size), c.size+v3Overhead)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := codec.Open(c.d, packet); err == nil {
				t.Fatalf("%+v opened", c)
			}
		}
	}
	if PQInitSize != 1216 || PQInitFragmentSize != 609 || PQAckSize != 1136 || PQInitWire != 656 || PQAckWire > 1232 {
		t.Fatalf("sizes %d %d", PQInitSize, PQAckSize)
	}
}

// TestPQCombinerKAT pins the combiner: k = HKDF-SHA256(root ‖ ssX ‖ ssM, SHA-256(init ‖ ack), "cuven/v4") with root
// = HKDF-SHA256(rk, nil, "cuven/v4"). The expected values were computed independently with this Python 3 script
// (RFC 5869 HKDF over the standard hmac module):
//
//	import hmac, hashlib
//	def hkdf(ikm, salt, info):
//	    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
//	    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
//	root = hkdf(b"\x01" * 32, b"", b"cuven/v4")
//	init, ack = b"\x04" * 1216, b"\x05" * 1136
//	k = hkdf(root + b"\x02" * 32 + b"\x03" * 32, hashlib.sha256(init + ack).digest(), b"cuven/v4")
func TestPQCombinerKAT(t *testing.T) {
	rk := bytes.Repeat([]byte{0x01}, KeySize)
	root, err := pqRoot(rk)
	if err != nil {
		t.Fatal(err)
	}
	ssX := bytes.Repeat([]byte{0x02}, 32)
	ssM := bytes.Repeat([]byte{0x03}, mlkem.SharedKeySize)
	init := bytes.Repeat([]byte{0x04}, PQInitSize)
	ack := bytes.Repeat([]byte{0x05}, PQAckSize)
	k, err := pqSessionKey(root[:], ssX, ssM, init, ack)
	if err != nil {
		t.Fatal(err)
	}
	salt := sha256.Sum256(append(bytes.Clone(init), ack...))
	t.Logf("root %x salt %x k %x", root, salt, k)
	if got := hex.EncodeToString(root[:]); got != pqKATRoot {
		t.Fatalf("root %s, want %s", got, pqKATRoot)
	}
	if got := hex.EncodeToString(k); got != pqKATKey {
		t.Fatalf("k %s, want %s", got, pqKATKey)
	}
	// Every input matters.
	for i, mutate := range []func(){
		func() { ssX[0] ^= 1 }, func() { ssM[0] ^= 1 }, func() { init[0] ^= 1 }, func() { ack[0] ^= 1 },
		func() { root[0] ^= 1 },
	} {
		mutate()
		other, err := pqSessionKey(root[:], ssX, ssM, init, ack)
		if err != nil || bytes.Equal(other, k) {
			t.Fatalf("input %d does not change k", i)
		}
		mutate()
	}
}

const (
	pqKATRoot = "4dec2d04f16ddaacf260a2973678c6caf9cc801fa224ed868bd8f3beeb6a11bf"
	pqKATKey  = "49a6a40087abf1406e0362985cd1c29a0c8737c6a87477cd9bef0a461801f0eb"
)

// sendPQInit sends both fragments of init under codec and returns the second envelope.
func sendPQInit(t *testing.T, socket *net.UDPConn, remote netip.AddrPort, codec *Codec, init *PQInitiator) []byte {
	t.Helper()
	var last []byte
	for _, fragment := range init.Fragments() {
		packet, err := codec.SealLimit(ClientToServer, PQInit, fragment, PQInitWire)
		if err != nil {
			t.Fatal(err)
		}
		write(t, socket, remote, packet)
		last = packet
	}
	return last
}

// pqClientExchange runs the client half against a raw UDP relay at remote from socket.
func pqClientExchange(t *testing.T, socket *net.UDPConn, remote netip.AddrPort, static *Codec) (*Codec, []byte) {
	t.Helper()
	init, err := NewPQInitiator()
	if err != nil {
		t.Fatal(err)
	}
	sendPQInit(t, socket, remote, static, init)
	kind, ack, err := static.Open(ServerToClient, readPacket(t, socket))
	if err != nil || kind != PQAck {
		t.Fatalf("relay answered PQInit with %v, %v", kind, err)
	}
	session, err := init.Finish(static, ack)
	if err != nil {
		t.Fatal(err)
	}
	return session, ack
}

// TestRelayPQExchange runs I12a against a raw UDP relay: the session moves to the new key in both directions, the
// static key no longer works on that session, a retransmitted PQInit gets the identical PQAck, and a client can
// run a new exchange from the same address.
func TestRelayPQExchange(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
	static := testVersionCodec(t, 7, Version3)
	client := localSocket(t)

	// A retransmission (same payload, new envelope) is answered with the same PQAck.
	init, _ := NewPQInitiator()
	sendPQInit(t, client, remote, static, init)
	_, ack1, _ := static.Open(ServerToClient, readPacket(t, client))
	replayed := sendPQInit(t, client, remote, static, init)
	_, ack2, _ := static.Open(ServerToClient, readPacket(t, client))
	if !bytes.Equal(ack1, ack2) {
		t.Fatal("a retransmitted PQInit got a different PQAck")
	}
	// The exact same envelope again is a replay: no answer.
	write(t, client, remote, replayed)
	expectSilence(t, client, "relay answered a replayed PQInit")
	session, err := init.Finish(static, ack1)
	if err != nil {
		t.Fatal(err)
	}

	// A probe under the new key is acknowledged under it.
	token := bytes.Repeat([]byte{3}, TokenSize)
	write(t, client, remote, encode(t, session, Probe, token))
	if kind, payload, err := session.Open(ServerToClient, readPacket(t, client)); err != nil || kind != ProbeAck ||
		!bytes.Equal(payload, token) {
		t.Fatalf("probe under the session key: %v %v", kind, err)
	}
	// Data under the new key reaches WireGuard, and replies come back under it.
	write(t, client, remote, encode(t, session, Data, wireGuardData(0xaa)))
	request, peer := read(t, upstream)
	if !bytes.Equal(request, wireGuardData(0xaa)) {
		t.Fatal("relay forwarded different data")
	}
	write(t, upstream, peer, wireGuardData(0xbb))
	reply := readPacket(t, client)
	if kind, payload, err := session.Open(ServerToClient, reply); err != nil || kind != Data ||
		!bytes.Equal(payload, wireGuardData(0xbb)) {
		t.Fatalf("reply under the session key: %v %v", kind, err)
	}
	if _, _, err := static.Open(ServerToClient, reply); err == nil {
		t.Fatal("the reply opened under the static key")
	}

	// A new exchange from the same address moves the session to its key.
	session2, _ := pqClientExchange(t, client, remote, static)
	write(t, client, remote, encode(t, session2, Data, wireGuardData(0xcc)))
	if request, _ := read(t, upstream); !bytes.Equal(request, wireGuardData(0xcc)) {
		t.Fatal("relay did not move the session to the new exchange")
	}
	// The previous key no longer reaches WireGuard.
	write(t, client, remote, encode(t, session, Data, wireGuardData(0xdd)))
	expectSilence(t, upstream, "relay forwarded data under a replaced session key")

	// Static envelopes never end a post-quantum session: they are easy to replay.
	write(t, client, remote, encode(t, static, Data, wireGuardData(0xee)))
	expectSilence(t, upstream, "relay took static data on a post-quantum session")
	write(t, client, remote, encode(t, session2, Data, wireGuardData(0xef)))
	if request, _ := read(t, upstream); !bytes.Equal(request, wireGuardData(0xef)) {
		t.Fatal("the post-quantum session ended")
	}
}

// TestRelayPQReplayKeepsSession: a static envelope recorded from another client and replayed from the victim's
// address does not end the victim's post-quantum session (review finding C1).
func TestRelayPQReplayKeepsSession(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
	static := testVersionCodec(t, 7, Version3)
	other, victim := localSocket(t), localSocket(t)
	recorded := encode(t, static, Data, wireGuardData(1))
	write(t, other, remote, recorded)
	read(t, upstream)
	session, _ := pqClientExchange(t, victim, remote, static)
	write(t, victim, remote, encode(t, session, Data, wireGuardData(2)))
	read(t, upstream)
	write(t, victim, remote, recorded) // The attacker spoofs the victim's address.
	expectSilence(t, upstream, "relay forwarded a replay")
	write(t, victim, remote, encode(t, session, Data, wireGuardData(3)))
	if request, _ := read(t, upstream); !bytes.Equal(request, wireGuardData(3)) {
		t.Fatal("a replayed static envelope ended the post-quantum session")
	}
}

// TestRelayPQPendingPerSource: one address cannot hold every answered-exchange slot (review finding C2).
func TestRelayPQPendingPerSource(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream),
		MaxPeers: 8})
	static := testVersionCodec(t, 7, Version3)
	for range pqPendingPerBucket {
		pqClientExchange(t, localSocket(t), remote, static)
	}
	init, _ := NewPQInitiator()
	flood := localSocket(t)
	sendPQInit(t, flood, remote, static, init)
	expectSilence(t, flood, "one address held more than its share of exchanges")
	// Its slots free when an exchange completes or after pqPendingTTL.
}

// TestRelayPQWireSizes: the relay's PQAck is sealed unpadded and fits a 1232-byte path (review finding C4).
func TestRelayPQWireSizes(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
	static := testVersionCodec(t, 7, Version3)
	client := localSocket(t)
	init, _ := NewPQInitiator()
	sendPQInit(t, client, remote, static, init)
	if ack := readPacket(t, client); len(ack) != PQAckWire || len(ack) > 1232 {
		t.Fatalf("PQAck of %d bytes", len(ack))
	}
}

// TestRelayPQRejects: another key's PQInit, a PQAck from a client and a PQInit on a v2 relay get no answer.
func TestRelayPQRejects(t *testing.T) {
	upstream := localSocket(t)
	remote := startRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(upstream)})
	client := localSocket(t)
	init, _ := NewPQInitiator()
	sendPQInit(t, client, remote, testVersionCodec(t, 8, Version3), init)
	expectSilence(t, client, "relay answered a PQInit under another key")
	static := testVersionCodec(t, 7, Version3)
	forged, err := static.sealV3Size(ClientToServer, PQAck, make([]byte, PQAckSize), PQAckSize+v3Overhead)
	if err != nil {
		t.Fatal(err)
	}
	write(t, client, remote, forged)
	expectSilence(t, client, "relay answered a client PQAck")
	// The relay still serves the client normally afterwards.
	write(t, client, remote, encode(t, static, Data, wireGuardData(1)))
	if request, _ := read(t, upstream); !bytes.Equal(request, wireGuardData(1)) {
		t.Fatal("relay stopped serving after refused exchanges")
	}
}

func FuzzRespondPQ(f *testing.F) {
	init, _ := NewPQInitiator()
	f.Add(init.Payload())
	f.Add(make([]byte, PQInitSize))
	static, _ := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	f.Fuzz(func(t *testing.T, payload []byte) {
		ack, session, err := RespondPQ(static, payload)
		if err != nil {
			if ack != nil || session != nil {
				t.Fatal("output with an error")
			}
			return
		}
		if len(payload) != PQInitSize || len(ack) != PQAckSize || !session.PQSession() {
			t.Fatalf("accepted %d bytes, ack %d", len(payload), len(ack))
		}
	})
}

func BenchmarkPQExchange(b *testing.B) {
	static, _ := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	for b.Loop() {
		init, _ := NewPQInitiator()
		ack, _, err := RespondPQ(static, init.Payload())
		if err != nil {
			b.Fatal(err)
		}
		if _, err := init.Finish(static, ack); err != nil {
			b.Fatal(err)
		}
	}
}
