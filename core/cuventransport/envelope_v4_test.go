package cuventransport

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
)

// v4Session is a TLS 1.3 session whose exporter is HMAC(secret, label ‖ context): distinct per label and context.
func v4Session(secret, alpn string) TLSSession {
	return TLSSession{HandshakeComplete: true, Version: tls.VersionTLS13, NegotiatedProtocol: alpn,
		ExportKeyingMaterial: func(label string, context []byte, length int) ([]byte, error) {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(label))
			mac.Write(context)
			return mac.Sum(nil)[:length], nil
		}}
}

func v4Pair(t *testing.T, chacha bool) *Codec {
	t.Helper()
	c, err := NewHTTPS3CodecV4Session(bytes.Repeat([]byte{7}, KeySize), v4Session("s", "h3"), 4, chacha)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestV4RoundTripAndSizes(t *testing.T) {
	for _, chacha := range []bool{false, true} {
		c := v4Pair(t, chacha)
		for _, n := range []int{1, 2, 100, MaxPayloadSize} {
			payload := bytes.Repeat([]byte{0}, n) // a payload ending in zeros keeps them
			payload[0] = 9
			// Every size from payload+21 to MaxDatagramSize is reachable (no off-grid size).
			for _, size := range []int{n + v4Overhead, n + v4Overhead + 1, n + v4Overhead + 2, MaxDatagramSize} {
				if size > MaxDatagramSize {
					continue
				}
				packet, err := c.sealV4Size(ClientToServer, Data, payload, size)
				if err != nil || len(packet) != size {
					t.Fatalf("chacha %v n %d size %d: %d B, %v", chacha, n, size, len(packet), err)
				}
				kind, got, err := c.Open(ClientToServer, packet)
				if err != nil || kind != Data || !bytes.Equal(got, payload) {
					t.Fatalf("chacha %v n %d size %d: %v %v", chacha, n, size, kind, err)
				}
			}
		}
	}
	if v4Pair(t, false).Overhead() != 21 {
		t.Fatal("v4 overhead is not 21 B")
	}
}

// TestV4PolicyTargetsReachable (R1): every target the size policy picks is the sealed size.
func TestV4PolicyTargetsReachable(t *testing.T) {
	base := v4Pair(t, false)
	for n := 1; n <= 300; n += 7 {
		for target := n + v4Overhead; target <= n+v4Overhead+40; target++ {
			c := base.WithSizePolicy(fixedPolicy{size: target})
			packet, err := c.Seal(ClientToServer, Data, bytes.Repeat([]byte{1}, n))
			if err != nil || len(packet) != target {
				t.Fatalf("n %d target %d: %d B, %v", n, target, len(packet), err)
			}
		}
	}
}

// TestV4CopiesShareCounter (R3): seals through a codec and two WithSizePolicy copies take distinct, increasing
// counters.
func TestV4CopiesShareCounter(t *testing.T) {
	c := v4Pair(t, false)
	copies := []*Codec{c, c.WithSizePolicy(fixedPolicy{size: 200}), c.WithSizePolicy(fixedPolicy{size: 300})}
	last := -1
	for i := range 9 {
		packet, err := copies[i%3].Seal(ClientToServer, Data, []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if n := int(binary.BigEndian.Uint32(packet)); n <= last {
			t.Fatalf("seal %d reused or reordered counter %d after %d", i, n, last)
		} else {
			last = n
		}
	}
}

// TestV4KeysDistinct: different streams, the two directions, and v3 against v4 of the same stream never share a key.
func TestV4KeysDistinct(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	session := v4Session("s", "h3")
	a, _ := NewHTTPS3CodecV4Session(key, session, 0, false)
	b, _ := NewHTTPS3CodecV4Session(key, session, 4, false)
	if a.v4[0].base == b.v4[0].base || a.v4[0].base == a.v4[1].base {
		t.Fatal("streams or directions share a v4 key")
	}
	packet, _ := a.Seal(ClientToServer, Data, []byte("x"))
	if _, _, err := b.Open(ClientToServer, packet); err == nil {
		t.Fatal("another stream's key opened the envelope")
	}
	v3, _ := NewHTTPS3CodecSession(key, session, 0)
	if _, _, err := v3.Open(ClientToServer, packet); err == nil {
		t.Fatal("the v3 codec of the same stream opened a v4 envelope")
	}
}

// TestV4Window: reordering up to the window opens, a repeat is dropped, an envelope below the window is dropped, and
// neither drop counts as a failed open.
func TestV4Window(t *testing.T) {
	c := v4Pair(t, false)
	var sealed [][]byte
	for range v4Window + 2 {
		p, _ := c.Seal(ClientToServer, Data, []byte("x"))
		sealed = append(sealed, p)
	}
	last := sealed[len(sealed)-1]
	if _, _, err := c.Open(ClientToServer, last); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Open(ClientToServer, sealed[len(sealed)-v4Window]); err != nil { // oldest inside the window
		t.Fatalf("reordered inside the window: %v", err)
	}
	if _, _, err := c.Open(ClientToServer, last); !errors.Is(err, ErrV4Replay) {
		t.Fatalf("repeat: %v", err)
	}
	if _, _, err := c.Open(ClientToServer, sealed[0]); !errors.Is(err, ErrV4Replay) {
		t.Fatalf("below the window: %v", err)
	}
	if c.v4[0].failures != 0 {
		t.Fatal("window drops counted as failed opens")
	}
}

// TestV4DecodeAcrossBoundaries: counters past 2^32 (the truncation) and across an AES-GCM epoch decode and open.
func TestV4DecodeAcrossBoundaries(t *testing.T) {
	for _, start := range []uint64{1<<32 - 3, 1<<v4EpochBits - 2} {
		c := v4Pair(t, false)
		c.v4[0].next.Store(start)
		c.v4[0].highest, c.v4[0].seen = start-1, true
		var sealed [][]byte
		for range 5 {
			p, _ := c.Seal(ClientToServer, Data, []byte("x"))
			sealed = append(sealed, p)
		}
		for _, i := range []int{4, 0, 2, 1, 3} { // reordered across the boundary
			if _, _, err := c.Open(ClientToServer, sealed[i]); err != nil {
				t.Fatalf("start %#x envelope %d: %v", start, i, err)
			}
		}
	}
}

// TestV4Desync (R3): V4DesyncFailures failed opens in a row set Desynced; a success resets the count; malformed
// plaintexts and window drops do not count.
func TestV4Desync(t *testing.T) {
	c := v4Pair(t, false)
	good, _ := c.Seal(ClientToServer, Data, []byte("x"))
	garbage := bytes.Repeat([]byte{0x55}, 100)
	for range V4DesyncFailures - 1 {
		c.Open(ClientToServer, garbage)
	}
	if c.Desynced(ClientToServer) {
		t.Fatal("desynced before the threshold")
	}
	c.Open(ClientToServer, good)
	c.Open(ClientToServer, good) // a repeat: not a failure
	for range V4DesyncFailures - 1 {
		c.Open(ClientToServer, garbage)
	}
	if c.Desynced(ClientToServer) {
		t.Fatal("a success did not reset the count, or a drop counted")
	}
	c.Open(ClientToServer, garbage)
	if !c.Desynced(ClientToServer) {
		t.Fatal("not desynced at the threshold")
	}
}

// TestV4Malformed (R3): an authenticated plaintext that is empty or all zeros has no kind and is refused as
// malformed, not as a failed open.
func TestV4Malformed(t *testing.T) {
	c := v4Pair(t, false)
	for _, plain := range [][]byte{{}, {0, 0, 0}} {
		s := c.v4[0]
		n := s.next.Add(1) - 1
		a, _ := s.aead(n)
		var nonce [v4NonceSize]byte
		binary.BigEndian.PutUint64(nonce[4:], n)
		packet := binary.BigEndian.AppendUint32(nil, uint32(n))
		packet = a.Seal(packet, nonce[:], plain, nil)
		if _, _, err := c.Open(ClientToServer, packet); !errors.Is(err, ErrV4Malformed) {
			t.Fatalf("plaintext %x: %v", plain, err)
		}
	}
	if c.v4[0].failures != 0 {
		t.Fatal("malformed counted as failed opens")
	}
}

// TestV4TCPStrict (R3): on the TCP carrier counters only increase; a gap (a sealed envelope dropped by the sender's
// queue) is allowed, a repeat or an older counter is a replay.
func TestV4TCPStrict(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	session := v4Session("s", h2Protocol)
	bearer, _ := HTTPS2AuthorizationV4(key, session)
	c, err := NewHTTPS2CodecV4(key, session, bearer, &V4Requests{}, false)
	if err != nil {
		t.Fatal(err)
	}
	// The sender's queue dropped p1 after sealing it: p2 still opens; p0 and p2 again are replays, not failures.
	p0, _ := c.Seal(ClientToServer, Data, []byte("a"))
	p1, _ := c.Seal(ClientToServer, Data, []byte("b"))
	p2, _ := c.Seal(ClientToServer, Data, []byte("c"))
	for _, p := range [][]byte{p0, p2} {
		if _, _, err := c.Open(ClientToServer, p); err != nil {
			t.Fatalf("after a dropped envelope: %v", err)
		}
	}
	// p1 arriving after p2 is inside the shared window but below the highest: a replay on TCP (R3).
	for _, p := range [][]byte{p1, p0, p2} {
		if _, _, err := c.Open(ClientToServer, p); !errors.Is(err, ErrV4Replay) {
			t.Fatalf("an older or repeated counter on TCP: %v", err)
		}
	}
	if c.v4[0].failures != 0 {
		t.Fatal("TCP replays counted as failed opens")
	}
}

// TestV4TCPRequests (R3): the bearer is verified before r is checked; a repeated r is refused; the (N+1)th request
// on one connection is refused; an invalid bearer consumes no slot; two requests get different keys; a bearer from
// another connection fails.
func TestV4TCPRequests(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	session := v4Session("s", h2Protocol)
	used := &V4Requests{}
	first, _ := HTTPS2AuthorizationV4(key, session)
	a, err := NewHTTPS2CodecV4(key, session, first, used, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPS2CodecV4(key, session, first, used, false); err == nil {
		t.Fatal("a repeated request value was accepted")
	}
	second, _ := HTTPS2AuthorizationV4(key, session)
	b, _ := NewHTTPS2CodecV4(key, session, second, used, false)
	if a.v4[0].base == b.v4[0].base {
		t.Fatal("two requests on one connection share a key")
	}
	other, _ := HTTPS2AuthorizationV4(key, v4Session("other", h2Protocol))
	if _, err := NewHTTPS2CodecV4(key, session, other, used, false); err == nil {
		t.Fatal("a bearer from another connection was accepted")
	}
	if _, err := NewHTTPS2CodecV4(key, session, "Bearer garbage", used, false); err == nil || len(used.used) != 2 {
		t.Fatal("an invalid bearer was accepted or consumed a slot")
	}
	for len(used.used) < V4RequestsPerConnection {
		bearer, _ := HTTPS2AuthorizationV4(key, session)
		if _, err := NewHTTPS2CodecV4(key, session, bearer, used, false); err != nil {
			t.Fatal(err)
		}
	}
	extra, _ := HTTPS2AuthorizationV4(key, session)
	if _, err := NewHTTPS2CodecV4(key, session, extra, used, false); err == nil {
		t.Fatal("the (N+1)th request was accepted")
	}
}

// TestSplitPieceBoundaries (R1): a leftover constant fails. v4: data of room-21 seals unsplit to exactly room; at
// room-20 it splits, piece 0 carries room-25 and seals to room. v3 the same at room-47 and room-51.
func TestSplitPieceBoundaries(t *testing.T) {
	const room = 1300
	v3, _ := NewCodecVersion(bytes.Repeat([]byte{7}, KeySize), Version3)
	for _, c := range []*Codec{v4Pair(t, false), v3} {
		o := c.Overhead()
		full := c.WithSizePolicy(fixedPolicy{size: room})
		if p, err := full.SealLimit(ClientToServer, Data, make([]byte, room-o), room); err != nil || len(p) != room {
			t.Fatalf("overhead %d: unsplit %d B, %v", o, len(p), err)
		}
		if piece := c.SplitPiece(room); piece != room-o-SplitHeader {
			t.Fatalf("overhead %d: SplitPiece %d", o, piece)
		}
		first, _, ok := SplitPieces(make([]byte, room-o+1), c.SplitPiece(room))
		if !ok || len(first) != room-o-SplitHeader {
			t.Fatalf("overhead %d: piece 0 %d B", o, len(first))
		}
	}
}

// TestV4EpochSubkeysDiffer (R3): the AEADs either side of an epoch boundary differ, so AES-GCM never runs past 2^23
// envelopes under one key.
func TestV4EpochSubkeysDiffer(t *testing.T) {
	s := v4Pair(t, false).v4[0]
	var nonce [v4NonceSize]byte
	seal := func(n uint64) []byte {
		a, err := s.aead(n)
		if err != nil {
			t.Fatal(err)
		}
		return a.Seal(nil, nonce[:], []byte("same"), nil)
	}
	if bytes.Equal(seal(1<<v4EpochBits-1), seal(1<<v4EpochBits)) {
		t.Fatal("counters 2^23-1 and 2^23 use the same AES-GCM key")
	}
	if !bytes.Equal(seal(0), seal(1<<v4EpochBits-1)) {
		t.Fatal("one epoch used two keys")
	}
}

// TestV4AEADBoundIntoKey (R3): a codec derived for ChaCha20-Poly1305 does not open an AES-GCM one's envelopes of the
// same request: the choice is in the key derivation.
func TestV4AEADBoundIntoKey(t *testing.T) {
	aes, chacha := v4Pair(t, false), v4Pair(t, true)
	if aes.v4[0].base == chacha.v4[0].base {
		t.Fatal("the AEAD choice is not part of the key")
	}
}

// TestV4RequestsConcurrent (R3): two concurrent requests with the same r on one connection: exactly one passes.
func TestV4RequestsConcurrent(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	session := v4Session("s", h2Protocol)
	bearer, _ := HTTPS2AuthorizationV4(key, session)
	for range 50 {
		used := &V4Requests{}
		var wg sync.WaitGroup
		var mu sync.Mutex
		passed := 0
		for range 2 {
			wg.Go(func() {
				if _, err := NewHTTPS2CodecV4(key, session, bearer, used, false); err == nil {
					mu.Lock()
					passed++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if passed != 1 {
			t.Fatalf("%d of two concurrent same-r requests passed", passed)
		}
	}
}

// flightPair returns the client's v3 exporter-bound codec and the relay's v4 codec with the request-flight allowance,
// for one request.
func flightPair(t *testing.T) (client3, client4, relay *Codec) {
	t.Helper()
	key := bytes.Repeat([]byte{7}, KeySize)
	session := v4Session("s", "h3")
	client3, _ = NewHTTPS3CodecSession(key, session, 4)
	client4, _ = NewHTTPS3CodecV4Session(key, session, 4, false)
	relay, err := envelopeV4{on: true}.sessionCodecWithFlight(key, session, 4)
	if err != nil {
		t.Fatal(err)
	}
	return client3, client4, relay
}

// TestV4RequestFlight (lead, ENVELOPE-V4 §4.4): the relay accepts at most two request-flight envelopes under the v3
// exporter-bound key, only as capsules and only before the first v4 envelope; everything else opens as v4 only.
func TestV4RequestFlight(t *testing.T) {
	seal := func(c *Codec, kind Kind, payload []byte) []byte {
		t.Helper()
		p, err := c.Seal(ClientToServer, kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	open := func(c *Codec, p []byte, capsule bool) error {
		_, _, err := c.openInbound(ClientToServer, nil, inbound{packet: p, capsule: capsule})
		return err
	}
	t.Run("two accepted, third refused", func(t *testing.T) {
		client3, _, relay := flightPair(t)
		for i := range 2 {
			if err := open(relay, seal(client3, Data, []byte{byte(i + 1)}), true); err != nil {
				t.Fatalf("flight envelope %d: %v", i, err)
			}
		}
		if open(relay, seal(client3, Data, []byte{3}), true) == nil {
			t.Fatal("a third v3 envelope was accepted")
		}
	})
	t.Run("v3 after the first v4 refused", func(t *testing.T) {
		client3, client4, relay := flightPair(t)
		if err := open(relay, seal(client4, Data, []byte{1}), true); err != nil {
			t.Fatal(err)
		}
		if open(relay, seal(client3, Data, []byte{2}), true) == nil {
			t.Fatal("a v3 envelope after the response was accepted")
		}
	})
	t.Run("v3 capsule after a v4 datagram refused", func(t *testing.T) {
		client3, client4, relay := flightPair(t)
		if err := open(relay, seal(client4, Data, []byte{1}), false); err != nil {
			t.Fatal(err)
		}
		if open(relay, seal(client3, Data, []byte{2}), true) == nil {
			t.Fatal("a v3 capsule after a v4 datagram was accepted")
		}
	})
	t.Run("v3 datagram refused", func(t *testing.T) {
		client3, _, relay := flightPair(t)
		if open(relay, seal(client3, Data, []byte{1}), false) == nil {
			t.Fatal("a v3 datagram was accepted")
		}
	})
	t.Run("old relay unaffected", func(t *testing.T) {
		key := bytes.Repeat([]byte{7}, KeySize)
		session := v4Session("s", "h3")
		client3, _ := NewHTTPS3CodecSession(key, session, 4)
		relay, _ := envelopeV4{}.sessionCodecWithFlight(key, session, 4) // no grant: v3, no allowance
		for i := range 5 {
			if err := open(relay, seal(client3, Data, []byte{byte(i + 1)}), i%2 == 0); err != nil {
				t.Fatalf("v3 envelope %d: %v", i, err)
			}
		}
	})
}

// TestV4EarlyGraceNotFailures (R3): envelopes under the early key of 快速恢复连接, opened in the grace after an upgrade
// to a v4 session codec, are not failed v4 opens: more than V4DesyncFailures of them never desync.
func TestV4EarlyGraceNotFailures(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	var nonce [EarlyNonceSize]byte
	relayEarly, err := NewHTTPS3EarlyCodec(key, nonce, 4)
	if err != nil {
		t.Fatal(err)
	}
	clientEarly, _ := NewHTTPS3EarlyCodec(key, nonce, 4)
	v4, _ := NewHTTPS3CodecV4Session(key, v4Session("s", "h3"), 4, false)
	if err := relayEarly.Upgrade(v4); err != nil {
		t.Fatal(err)
	}
	for i := range V4DesyncFailures + 10 {
		p, err := clientEarly.Seal(ClientToServer, Data, []byte{byte(i), 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := relayEarly.Open(ClientToServer, p); err != nil {
			t.Fatalf("early envelope %d in the grace: %v", i, err)
		}
	}
	if relayEarly.Desynced(ClientToServer) || relayEarly.upgraded().Desynced(ClientToServer) {
		t.Fatal("early-key envelopes in the grace counted as failed v4 opens")
	}
}

// TestNegotiateEV4ByKind (R3): ev4 is granted only on the carrier kinds the relay lists, and e4c never without ev4,
// whatever the client asks.
func TestNegotiateEV4ByKind(t *testing.T) {
	sid := [SessionIDSize]byte(bytes.Repeat([]byte{6}, SessionIDSize))
	for _, kinds := range []EnvelopeV4Kinds{{H3: true}, {TCP: true}, {H3: true, TCP: true}} {
		h := newRelayHub(nil, RelayConfig{Negotiation: Negotiation{Offer: NegSetOf(NegEV4, NegE4C), EnvelopeV4: kinds}},
			HTTPS3Options{}, true)
		for _, asks := range []NegSet{NegSetOf(NegE4C), NegSetOf(NegEV4, NegE4C), NegSetOf(NegEV4)} {
			for _, quic := range []bool{true, false} {
				_, _, granted, _ := h.negotiateCarrier(ClientFeatures{SessionID: sid, Bits: asks}.Header(), quic)
				on := (quic && kinds.H3) || (!quic && kinds.TCP)
				wantEV4 := on && asks.Has(NegEV4)
				if granted.bits.Has(NegEV4) != wantEV4 || granted.bits.Has(NegE4C) != (wantEV4 && asks.Has(NegE4C)) {
					t.Fatalf("kinds %+v quic %v asked %v granted %v", kinds, quic, asks, granted.bits)
				}
			}
		}
	}
}

// TestV4TCPFlightAllowance (R3): the TCP carrier's v4 codec opens the request flight (the coalesced initiation)
// under the v3 per-session key as a capsule.
func TestV4TCPFlightAllowance(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	session := v4Session("s", h2Protocol)
	bearer, _ := HTTPS2AuthorizationV4(key, session)
	relay, err := h2SessionCodec(key, session, bearer, &V4Requests{}, envelopeV4{on: true})
	if err != nil || relay.version != Version4 {
		t.Fatalf("relay codec %v", err)
	}
	client3, _ := NewHTTPS2Codec(key, session)
	p, _ := client3.Seal(ClientToServer, Data, []byte("initiation"))
	if _, got, err := relay.openInbound(ClientToServer, nil, inbound{packet: p, capsule: true}); err != nil ||
		string(got) != "initiation" {
		t.Fatalf("the request flight did not open: %v", err)
	}
}

// TestTCPCarrierEV4Withdrawn (R3): a TCP carrier request that asks ev4 and e4c with the per-session bearer is
// authorized with neither granted, and the session works on version 3.
func TestTCPCarrierEV4Withdrawn(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: NegSetOf(NegEV4, NegE4C),
		EnvelopeV4: EnvelopeV4Kinds{TCP: true}}}, HTTPS3Options{})
	client := ClientFeatures{SessionID: [SessionIDSize]byte{3}, Bits: NegSetOf(NegEV4, NegE4C)}
	stream := f.dialTCP(t).open(t, key, client.Header())
	features := ParseRelayHeaders(stream.response.Header, client)
	if features.Granted(NegEV4) || features.Granted(NegE4C) {
		t.Fatalf("granted ev4/e4c to a per-session bearer: %q", stream.response.Header.Get(RelayXHeader))
	}
	stream.exchangeProbe(t)
}

// TestV4EarlyDesync (R3): an early session upgraded to a v4 session codec reports the v4 codec's desync.
func TestV4EarlyDesync(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	var nonce [EarlyNonceSize]byte
	early, _ := NewHTTPS3EarlyCodec(key, nonce, 4)
	v4, _ := NewHTTPS3CodecV4Session(key, v4Session("s", "h3"), 4, false)
	if err := early.Upgrade(v4); err != nil {
		t.Fatal(err)
	}
	good, _ := v4.Seal(ClientToServer, Data, []byte("x"))
	early.Open(ClientToServer, good) // the peer has upgraded: early-key envelopes no longer open
	for range V4DesyncFailures {
		early.Open(ClientToServer, bytes.Repeat([]byte{0x55}, 100))
	}
	if !early.Desynced(ClientToServer) {
		t.Fatal("an upgraded early session never reports the v4 desync")
	}
}
