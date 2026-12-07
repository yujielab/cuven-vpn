package cuventransport

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestSplitPiecesHalf(t *testing.T) {
	for _, n := range []int{1, 2, 3, 1312, 1405, 2 * MaxPayloadSize} {
		p := bytes.Repeat([]byte{7}, n)
		a, b := splitPieces(p)
		if len(a)+len(b) != n || len(a) < len(b) || len(a)-len(b) > 1 {
			t.Fatalf("%d: %d + %d", n, len(a), len(b))
		}
	}
}

func TestSplitExpiry(t *testing.T) {
	for _, tc := range []struct{ srtt, want time.Duration }{
		{0, splitMinExpiry}, {50 * time.Millisecond, splitMinExpiry}, {300 * time.Millisecond, 600 * time.Millisecond},
		{5 * time.Second, splitMaxExpiry},
	} {
		if got := splitExpiry(tc.srtt); got != tc.want {
			t.Errorf("splitExpiry(%v) = %v, want %v", tc.srtt, got, tc.want)
		}
	}
}

func TestSplitReassembler(t *testing.T) {
	now := time.Unix(1000, 0)
	payload := bytes.Repeat([]byte("abcdefg"), 190) // 1330 B
	a, b := splitPieces(payload)

	t.Run("either order", func(t *testing.T) {
		for _, order := range [][2]int{{0, 1}, {1, 0}} {
			r := NewSplitReassembler()
			pieces := [2][]byte{a, b}
			if _, ok := r.Add(1, order[0], 2, pieces[order[0]], now, 0, nil); ok {
				t.Fatal("one piece completed a pair")
			}
			got, ok := r.Add(1, order[1], 2, pieces[order[1]], now, 0, nil)
			if !ok || !bytes.Equal(got, payload) {
				t.Fatalf("order %v: %v %d bytes", order, ok, len(got))
			}
			if len(r.pending) != 0 || r.Incomplete() != 0 {
				t.Fatal("state left after delivery")
			}
		}
	})
	t.Run("duplicates and malformed pieces", func(t *testing.T) {
		r := NewSplitReassembler()
		r.Add(2, 0, 2, a, now, 0, nil)
		if _, ok := r.Add(2, 0, 2, a, now, 0, nil); ok {
			t.Fatal("a duplicate piece completed a pair")
		}
		for _, bad := range []struct {
			index, count int
			piece        []byte
		}{{0, 3, a}, {2, 2, a}, {-1, 2, a}, {1, 2, nil}, {1, 2, make([]byte, MaxPayloadSize+1)}} {
			if _, ok := r.Add(3, bad.index, bad.count, bad.piece, now, 0, nil); ok {
				t.Fatalf("malformed piece %+v accepted", bad)
			}
		}
		if got, ok := r.Add(2, 1, 2, b, now, 0, nil); !ok || !bytes.Equal(got, payload) {
			t.Fatal("the pair after a duplicate")
		}
	})
	t.Run("a lost half expires and is counted", func(t *testing.T) {
		r := NewSplitReassembler()
		r.Add(4, 0, 2, a, now, 100*time.Millisecond, nil)
		later := now.Add(splitExpiry(100*time.Millisecond) + time.Millisecond)
		if _, ok := r.Add(4, 1, 2, b, later, 0, nil); ok {
			t.Fatal("a half joined its pair after the expiry")
		}
		if r.Incomplete() != 1 {
			t.Fatalf("incomplete %d, want 1", r.Incomplete())
		}
	})
	t.Run("bounded: the oldest is evicted", func(t *testing.T) {
		r := NewSplitReassembler()
		for id := range uint16(maxSplitPending + 5) {
			r.Add(id, 0, 2, a, now.Add(time.Duration(id)*time.Microsecond), time.Second, nil)
		}
		if len(r.pending) != maxSplitPending || r.Incomplete() != 5 {
			t.Fatalf("pending %d, incomplete %d", len(r.pending), r.Incomplete())
		}
		if _, ok := r.pending[0]; ok {
			t.Fatal("the oldest was kept")
		}
		if got, ok := r.Add(maxSplitPending+4, 1, 2, b, now, 0, nil); !ok || !bytes.Equal(got, payload) {
			t.Fatal("the newest pair after eviction")
		}
	})
	// R1: the id wrapped within the expiry; a stale piece 0 and a fresh piece 1 of another length under the same
	// id are not one message: the fresh piece replaces the stale entry and joins its own piece 0.
	t.Run("a stale half of another shape replaces, never joins", func(t *testing.T) {
		r := NewSplitReassembler()
		r.Add(9, 0, 2, bytes.Repeat([]byte{1}, 300), now, time.Second, nil) // a stale piece 0 shorter than the fresh piece 1
		fresh := bytes.Repeat([]byte{2}, 1600)
		f0, f1 := fresh[:1190], fresh[1190:] // piece 0 fills the room (lead decision (b))
		if _, ok := r.Add(9, 1, 2, f1, now, time.Second, nil); ok {
			t.Fatal("a fresh piece joined a stale half of another length")
		}
		if r.Incomplete() != 1 {
			t.Fatalf("incomplete %d, want 1 (the stale half)", r.Incomplete())
		}
		if got, ok := r.Add(9, 0, 2, f0, now, time.Second, nil); !ok || !bytes.Equal(got, fresh) {
			t.Fatal("the fresh message after the replacement")
		}
	})
	// R3's case, in the shape of decision (b) (piece 0 fills the room): a stale p0 (40 B), then a new p1 (700 B) and
	// a new p0 (1190 B) → the new 1890 B message, incomplete 1.
	t.Run("R3: stale p0, new p1, new p0", func(t *testing.T) {
		r := NewSplitReassembler()
		r.Add(7, 0, 2, bytes.Repeat([]byte{0xee}, 40), now, time.Second, nil)
		msg := make([]byte, 1890)
		for i := range msg {
			msg[i] = byte(i)
		}
		p0, p1 := msg[:1190], msg[1190:]
		if _, ok := r.Add(7, 1, 2, p1, now, time.Second, nil); ok {
			t.Fatal("p1 joined the stale p0")
		}
		got, ok := r.Add(7, 0, 2, p0, now, time.Second, nil)
		if !ok || !bytes.Equal(got, msg) {
			t.Fatalf("got %v, want the new 1890-byte message", ok)
		}
		if r.Incomplete() != 1 {
			t.Fatalf("incomplete %d, want 1", r.Incomplete())
		}
	})
	// advance completes pairs for n ids from first, so the newest id moves on.
	advance := func(r *SplitReassembler, first uint16, n int) {
		for i := range n {
			id := first + uint16(i)
			r.Add(id, 0, 2, a, now, time.Second, nil)
			r.Add(id, 1, 2, b, now, time.Second, nil)
		}
	}
	// R3 probe 1: equal lengths. A stale p0 under id 5, then a whole wrap of the u16, then the fresh p1 of another
	// message of the same length under id 5: never joined.
	t.Run("R3 probe 1: equal lengths across a wrap", func(t *testing.T) {
		r := NewSplitReassembler()
		s0, _ := splitPieces(bytes.Repeat([]byte{0xee}, 1400))
		r.Add(5, 0, 2, s0, now, time.Second, nil)
		advance(r, 6, 65536-1) // ids 6 … 4: the newest is 4, id 5 comes round next
		fresh := bytes.Repeat([]byte{0x11}, 1400)
		f0, f1 := splitPieces(fresh)
		if _, ok := r.Add(5, 1, 2, f1, now, time.Second, nil); ok {
			t.Fatal("the fresh p1 joined the stale p0")
		}
		if got, ok := r.Add(5, 0, 2, f0, now, time.Second, nil); !ok || !bytes.Equal(got, fresh) {
			t.Fatal("the fresh message after the wrap")
		}
	})
	// R3 probe 2: a stale p1 held, then after a wrap the fresh p1 (another length) and p0: the fresh message completes.
	t.Run("R3 probe 2: a stale same-index half", func(t *testing.T) {
		r := NewSplitReassembler()
		_, s1 := splitPieces(bytes.Repeat([]byte{0xee}, 1000))
		r.Add(5, 1, 2, s1, now, time.Second, nil)
		advance(r, 6, 65536-1)
		fresh := bytes.Repeat([]byte{0x22}, 600)
		f0, f1 := splitPieces(fresh)
		r.Add(5, 1, 2, f1, now, time.Second, nil)
		if got, ok := r.Add(5, 0, 2, f0, now, time.Second, nil); !ok || !bytes.Equal(got, fresh) {
			t.Fatal("the fresh message after a stale same-index half")
		}
	})
	t.Run("serial arithmetic across 65535 to 0", func(t *testing.T) {
		r := NewSplitReassembler()
		r.Add(65535, 0, 2, a, now, time.Second, nil)
		advance(r, 0, 10) // the newest wraps to 9: id 65535 is 10 behind, still pending
		if got, ok := r.Add(65535, 1, 2, b, now, time.Second, nil); !ok || !bytes.Equal(got, payload) {
			t.Fatal("a pair across the wrap")
		}
		r.Add(20, 0, 2, a, now, time.Second, nil)
		advance(r, 21, splitWindow+1) // id 20 falls more than the window behind
		if _, ok := r.pending[20]; ok {
			t.Fatal("a half more than the window behind was kept")
		}
		if _, ok := r.Add(20, 1, 2, b, now, time.Second, nil); ok {
			t.Fatal("a piece more than the window behind joined anything")
		}
	})
	// R3's poisoning probe: 10 pairs at 100–109, one stray piece at 20100, then 5,000 genuine pairs at 110–5109.
	t.Run("poisoning: a stray far-off piece never blocks", func(t *testing.T) {
		r := NewSplitReassembler()
		advance(r, 100, 10)
		r.Add(20100, 0, 2, a, now, time.Second, nil)
		delivered := 0
		for i := range 5000 {
			id := uint16(110 + i)
			r.Add(id, 0, 2, a, now, time.Second, nil)
			if got, ok := r.Add(id, 1, 2, b, now, time.Second, nil); ok && bytes.Equal(got, payload) {
				delivered++
			}
		}
		if delivered < 4990 {
			t.Fatalf("%d of 5000 genuine pairs delivered after a stray piece", delivered)
		}
	})
	// R3: steady traffic with halves in flight, then one piece 1500 ids behind: it costs only itself.
	t.Run("one late piece far behind costs only itself", func(t *testing.T) {
		r := NewSplitReassembler()
		advance(r, 2000, 50)
		for id := uint16(2050); id < 2070; id++ { // 20 halves in flight
			r.Add(id, 0, 2, a, now, time.Second, nil)
		}
		before := r.Incomplete()
		if _, ok := r.Add(2070-1500, 1, 2, b, now, time.Second, nil); ok {
			t.Fatal("a far-behind piece completed something")
		}
		if r.Incomplete() != before+1 {
			t.Fatalf("incomplete +%d, want +1", r.Incomplete()-before)
		}
		delivered := 0
		for id := uint16(2050); id < 2070; id++ {
			if got, ok := r.Add(id, 1, 2, b, now, time.Second, nil); ok && bytes.Equal(got, payload) {
				delivered++
			}
		}
		for i := range 100 {
			id := uint16(2070 + i)
			r.Add(id, 0, 2, a, now, time.Second, nil)
			if got, ok := r.Add(id, 1, 2, b, now, time.Second, nil); ok && bytes.Equal(got, payload) {
				delivered++
			}
		}
		if delivered != 120 {
			t.Fatalf("%d of 120 pairs completed after a late piece", delivered)
		}
	})
	// R3: both halves of one (and of two) old messages held back together, 1500 behind, with 20 halves in flight:
	// only those messages are lost.
	for _, old := range []int{1, 2, 9, 32} {
		t.Run(fmt.Sprintf("both halves of %d old messages far behind", old), func(t *testing.T) {
			r := NewSplitReassembler()
			advance(r, 2000, 50)
			for id := uint16(2050); id < 2070; id++ {
				r.Add(id, 0, 2, a, now, time.Second, nil)
			}
			before := r.Incomplete()
			for i := range old {
				id := uint16(2070 - 1500 + i)
				r.Add(id, 0, 2, a, now, time.Second, nil)
				r.Add(id, 1, 2, b, now, time.Second, nil)
			}
			if got := r.Incomplete() - before; got != uint64(2*old) {
				t.Fatalf("incomplete +%d, want +%d", got, 2*old)
			}
			delivered := 0
			for id := uint16(2050); id < 2070; id++ {
				if got, ok := r.Add(id, 1, 2, b, now, time.Second, nil); ok && bytes.Equal(got, payload) {
					delivered++
				}
			}
			for i := range 100 {
				id := uint16(2070 + i)
				r.Add(id, 0, 2, a, now, time.Second, nil)
				if got, ok := r.Add(id, 1, 2, b, now, time.Second, nil); ok && bytes.Equal(got, payload) {
					delivered++
				}
			}
			if delivered != 120 {
				t.Fatalf("%d of 120 pairs completed", delivered)
			}
		})
	}
	t.Run("a lone far-ahead stray costs nothing", func(t *testing.T) {
		r := NewSplitReassembler()
		advance(r, 300, 10)
		r.Add(30000, 0, 2, a, now, time.Second, nil)
		before := r.Incomplete()
		delivered := 0
		for i := range 100 {
			id := uint16(310 + i)
			r.Add(id, 0, 2, a, now, time.Second, nil)
			if got, ok := r.Add(id, 1, 2, b, now, time.Second, nil); ok && bytes.Equal(got, payload) {
				delivered++
			}
		}
		if delivered != 100 || r.Incomplete() != before {
			t.Fatalf("%d of 100 delivered, incomplete +%d", delivered, r.Incomplete()-before)
		}
	})
	t.Run("a sequence restarted behind is followed after eight pieces", func(t *testing.T) {
		r := NewSplitReassembler()
		advance(r, 5000, 10)
		delivered := 0
		// The peer restarted at 0, 5,000 ids behind; its old region falls silent. While it was heard within the last
		// second the tracker stays; after that, eight confirming pieces move it.
		later := now.Add(splitMaxExpiry + 100*time.Millisecond)
		for i := range 100 {
			id := uint16(i)
			r.Add(id, 0, 2, a, later, time.Second, nil)
			if got, ok := r.Add(id, 1, 2, b, later, time.Second, nil); ok && bytes.Equal(got, payload) {
				delivered++
			}
		}
		if delivered < 100-splitConfirmBehind-1 {
			t.Fatalf("%d of 100 delivered after a restart behind", delivered)
		}
	})
	t.Run("a sequence restarted ahead is followed after two pieces", func(t *testing.T) {
		r := NewSplitReassembler()
		advance(r, 40000, 10)
		delivered := 0
		for i := range 100 { // the peer restarted at 0
			id := uint16(i)
			r.Add(id, 0, 2, a, now, time.Second, nil)
			if got, ok := r.Add(id, 1, 2, b, now, time.Second, nil); ok && bytes.Equal(got, payload) {
				delivered++
			}
		}
		if delivered < 99 {
			t.Fatalf("%d of 100 delivered after a restart", delivered)
		}
	})
	t.Run("a late piece of a completed id opens nothing", func(t *testing.T) {
		r := NewSplitReassembler()
		r.Add(8, 0, 2, a, now, 0, nil)
		r.Add(8, 1, 2, b, now, 0, nil)
		if _, ok := r.Add(8, 1, 2, b, now, 0, nil); ok || len(r.pending) != 0 {
			t.Fatal("a late piece of a completed id opened an entry")
		}
		r.Add(8, 0, 2, a, now.Add(2*time.Second), 0, nil)
		if r.Incomplete() != 0 {
			t.Fatalf("incomplete %d after late pieces, want 0", r.Incomplete())
		}
		for id := uint16(100); id < 100+splitRecent; id++ { // 8 newer completions push id 8 out of the ring
			r.Add(id, 0, 2, a, now, 0, nil)
			r.Add(id, 1, 2, b, now, 0, nil)
		}
		r.Add(8, 0, 2, a, now, 0, nil)
		if got, ok := r.Add(8, 1, 2, b, now, 0, nil); !ok || !bytes.Equal(got, payload) {
			t.Fatal("id 8 reused after it left the ring")
		}
	})
}

// splitPieces (tests only) returns the two pieces payload is split into: piece 0 is the larger half.
func splitPieces(payload []byte) (first, second []byte) {
	half := (len(payload) + 1) / 2
	return payload[:half], payload[half:]
}

// The relay grants spl only on HTTPS/3 and only when asked; beside fec only with FECWithSplit (the push's default;
// off, the v1 rule: a client asking for both gets fec). fec
// is HTTPS/3 only, granted beside ev4 too.
func TestSplitGrant(t *testing.T) {
	sid := [SessionIDSize]byte(bytes.Repeat([]byte{6}, SessionIDSize))
	h := newRelayHub(nil, RelayConfig{Negotiation: Negotiation{Offer: NegSetOf(NegSpl, NegFEC, NegEV4),
		EnvelopeV4: EnvelopeV4Kinds{H3: true}}}, HTTPS3Options{}, true)
	saved := FECWithSplit
	t.Cleanup(func() { FECWithSplit = saved })
	for _, c := range []struct {
		name     string
		asks     NegSet
		quic     bool
		want     NegSet
		splitOff bool // FECWithSplit off: the v1 rule, fec wins
	}{
		{"HTTPS/3", NegSetOf(NegSpl), true, NegSetOf(NegSpl), false},
		{"TCP", NegSetOf(NegSpl), false, 0, false},
		// FECWithSplit (the Solomon push's default): spl beside fec.
		{"with fec", NegSetOf(NegSpl, NegFEC), true, NegSetOf(NegSpl, NegFEC), false},
		{"with fec, FECWithSplit off", NegSetOf(NegSpl, NegFEC), true, NegSetOf(NegFEC), true},
		// LOSSY-1: fec only on HTTPS/3, never on the TCP carrier; beside ev4 (bit 19) too (wg's
		// TestHTTPS3LossRepairOverEnvelopeV4).
		{"fec over TCP", NegSetOf(NegFEC), false, 0, false},
		// spl only when the client asks for it, whatever FECWithSplit says.
		{"fec over HTTPS/3", NegSetOf(NegFEC), true, NegSetOf(NegFEC), false},
		{"fec with ev4", NegSetOf(NegFEC, NegEV4), true, NegSetOf(NegFEC, NegEV4), false},
		{"spl, fec and ev4", NegSetOf(NegSpl, NegFEC, NegEV4), true, NegSetOf(NegSpl, NegFEC, NegEV4), false},
		// An ev4 the operator does not grant on this carrier costs the session nothing (TCP: fec is HTTPS/3 only
		// anyway; the second hub has ev4 on no carrier).
		{"ev4 off on this carrier", NegSetOf(NegFEC, NegEV4), true, NegSetOf(NegFEC), false},
	} {
		FECWithSplit = !c.splitOff
		h := h
		if c.name == "ev4 off on this carrier" {
			h = newRelayHub(nil, RelayConfig{Negotiation: Negotiation{Offer: NegSetOf(NegSpl, NegFEC, NegEV4)}}, HTTPS3Options{}, true)
		}
		_, _, granted, headers := h.negotiateCarrier(ClientFeatures{SessionID: sid, Bits: c.asks}.Header(), c.quic)
		if granted.bits != c.want || ParseRelayExtras(headers.x).Granted != c.want {
			t.Errorf("%s: granted %v, Relay-X %q, want %v", c.name, granted.bits, headers.x, c.want)
		}
	}
}

// SealSplitPair: both pieces fit the room (sealed with it as their maximum; R1), piece 0 fills it under SplitRoom,
// ids are sequential per sender, and the pair reassembles to the message.
func TestSealSplitPair(t *testing.T) {
	key := bytes.Repeat([]byte{9}, KeySize)
	codec, err := NewCodecVersion(key, Version3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetSplitShape(SplitRoom) })
	message := make([]byte, 1312)
	for i := range message {
		message[i] = byte(i)
	}
	for _, shape := range []SplitShape{SplitRoom, SplitEqual} {
		SetSplitShape(shape)
		var ids SplitSender
		for _, room := range []int{1243, 1300, 1329, 900} {
			first, second, ok, err := SealSplitPair(codec, ServerToClient, &ids, message, room)
			if err != nil || !ok {
				t.Fatalf("shape %d room %d: ok %v, %v", shape, room, ok, err)
			}
			if len(first) > room || len(second) > room {
				t.Fatalf("shape %d room %d: pieces %d, %d over the room", shape, room, len(first), len(second))
			}
			r := NewSplitReassembler()
			var got []byte
			for i, sealed := range [2][]byte{first, second} {
				kind, payload, err := codec.Open(ServerToClient, sealed)
				if err != nil || kind != Split {
					t.Fatalf("piece %d: %v %v", i, kind, err)
				}
				id, index, piece, err := ParseSplit(payload)
				if err != nil || int(index) != i {
					t.Fatalf("piece %d: index %d, %v", i, index, err)
				}
				if shape == SplitRoom && i == 0 && len(piece) != SplitPiece(room) {
					t.Fatalf("room %d: piece 0 is %d bytes, want the room's %d", room, len(piece), SplitPiece(room))
				}
				got, _ = r.Add(id, int(index), SplitCount, piece, time.Now(), 0, nil)
			}
			if !bytes.Equal(got, message) {
				t.Fatalf("shape %d room %d: reassembled %d bytes", shape, room, len(got))
			}
		}
		if next := ids.NextID(); next != 4 {
			t.Fatalf("ids not sequential: the next is %d after four pairs", next)
		}
	}
	SetSplitShape(SplitRoom)
	var ids SplitSender
	for _, c := range []struct {
		name    string
		message []byte
		room    int
	}{
		{"fits one envelope", message[:500], 1243},
		{"needs three pieces", message, 700},
	} {
		if _, _, ok, _ := SealSplitPair(codec, ServerToClient, &ids, c.message, c.room); ok {
			t.Errorf("%s: split", c.name)
		}
	}
	SetSplitShape(SplitOff)
	if _, _, ok, _ := SealSplitPair(codec, ServerToClient, &ids, message, 1243); ok {
		t.Error("split with SplitOff")
	}
}

// FuzzSplitReassembler feeds arbitrary pieces: the reassembler never panics, never returns more than two payloads'
// worth, keeps at most maxSplitPending entries, and a returned message is always piece 0 followed by piece 1 of one id.
func FuzzSplitReassembler(f *testing.F) {
	f.Add([]byte{0, 5, 0, 2, 1, 2, 3, 0, 5, 1, 2, 4}, uint16(100))
	f.Fuzz(func(t *testing.T, script []byte, srttMs uint16) {
		r := NewSplitReassembler()
		now := time.Unix(1, 0)
		for len(script) >= 4 {
			id := uint16(script[0])<<8 | uint16(script[1])
			index, n := int(script[2]%3), int(script[3])
			script = script[4:]
			if n > len(script) {
				n = len(script)
			}
			piece := script[:n]
			script = script[n:]
			now = now.Add(time.Duration(n) * time.Millisecond)
			out, ok := r.Add(id, index, SplitCount, piece, now, time.Duration(srttMs)*time.Millisecond, nil)
			if ok && (len(out) == 0 || len(out) > SplitCount*MaxPayloadSize) {
				t.Fatalf("returned %d bytes", len(out))
			}
			if len(r.pending) > maxSplitPending {
				t.Fatalf("%d pending", len(r.pending))
			}
		}
	})
}

type roomConn struct {
	perfH3Conn
	room int
	sent []int
}

func (c *roomConn) send(envelope []byte) error { c.sent = append(c.sent, len(envelope)); return nil }
func (c *roomConn) maxEnvelope() int           { return c.room }

// A relay session without spl pads an envelope too large for the datagram room as usual on the fallback path, not
// at its exact length, now that the room is the live one (as the client does); one with spl splits it instead.
func TestRelayOversizedEnvelopeKeepsPadding(t *testing.T) {
	codec, err := NewCodecVersion(bytes.Repeat([]byte{9}, KeySize), Version3)
	if err != nil {
		t.Fatal(err)
	}
	codec = codec.WithSizePolicy(fullPolicy{})
	conn := &roomConn{room: 1200}
	plain := &hubSession{conn: conn, codec: codec}
	if err := plain.sendData(make([]byte, 1200)); err != nil {
		t.Fatal(err)
	}
	if err := plain.sendData(make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	if len(conn.sent) != 2 || conn.sent[0] != MaxDatagramSize || conn.sent[1] != 1200 {
		t.Fatalf("sent envelopes of %v bytes", conn.sent)
	}
	conn.sent = nil
	split := &hubSession{conn: conn, codec: codec, split: new(SplitSender)}
	if err := split.sendData(make([]byte, 1200)); err != nil {
		t.Fatal(err)
	}
	if len(conn.sent) != 2 || conn.sent[0] != 1200 || conn.sent[1] > 1200 {
		t.Fatalf("split sent envelopes of %v bytes", conn.sent)
	}
}

// SplitAdaptive splits while the room is new or changed within SplitSettle, and stops (the capsule path) once the
// same room has lasted that long; a change splits again. Other shapes always split.
func TestSplitGate(t *testing.T) {
	t.Cleanup(func() { SetSplitShape(SplitRoom) })
	now := time.Now()
	var always SplitGate
	if !always.Split(1200, now, 0) || !always.Split(1200, now.Add(time.Hour), 0) {
		t.Fatal("SplitRoom gated")
	}
	SetSplitShape(SplitAdaptive)
	var g SplitGate
	srtt := 80 * time.Millisecond
	settle := SplitSettle(srtt)
	if settle != 2*time.Second || SplitSettle(time.Second) != 10*time.Second {
		t.Fatalf("SplitSettle %v", settle)
	}
	for _, c := range []struct {
		room  int
		after time.Duration
		want  bool
	}{
		{1243, 0, true},
		{1243, settle - time.Millisecond, true},
		{1243, settle, false}, // a lasting low room: capsules
		{1334, settle, true},  // PMTUD stepped: split again
		{1334, 2 * settle, false},
	} {
		if got := g.Split(c.room, now.Add(c.after), srtt); got != c.want {
			t.Fatalf("room %d after %v: split %v, want %v", c.room, c.after, got, c.want)
		}
	}
}

// SealSplitPairHeadroom: past the room in front, each piece is a Split envelope within the room, and the pair
// reassembles the message, with and without the piece scratch.
func TestSealSplitPairHeadroom(t *testing.T) {
	codec, err := NewCodecVersion(bytes.Repeat([]byte{9}, KeySize), Version3)
	if err != nil {
		t.Fatal(err)
	}
	defer func(v bool) { SplitScratch = v }(SplitScratch)
	message := make([]byte, 1312)
	for i := range message {
		message[i] = byte(i * 7)
	}
	for _, scratch := range []bool{false, true} {
		SplitScratch = scratch
		for _, headroom := range []int{0, 3, 9} {
			var ids SplitSender
			room := 1243
			first, second, ok, err := SealSplitPairHeadroom(codec, ClientToServer, &ids, message, room, headroom)
			if err != nil || !ok {
				t.Fatalf("headroom %d: ok %v, %v", headroom, ok, err)
			}
			if len(first)-headroom > room || len(second)-headroom > room { // padding is the policy's, not fixed
				t.Fatalf("headroom %d: pieces %d+%d over the room", headroom, len(first), len(second))
			}
			r := NewSplitReassembler()
			var got []byte
			for i, sealed := range [2][]byte{first, second} {
				kind, payload, err := codec.Open(ClientToServer, sealed[headroom:])
				if err != nil || kind != Split {
					t.Fatalf("headroom %d piece %d: %v %v", headroom, i, kind, err)
				}
				id, index, piece, err := ParseSplit(payload)
				if err != nil || int(index) != i {
					t.Fatalf("headroom %d piece %d: index %d, %v", headroom, i, index, err)
				}
				got, _ = r.Add(id, int(index), SplitCount, piece, time.Now(), 0, nil)
			}
			if !bytes.Equal(got, message) {
				t.Fatalf("scratch %v headroom %d: reassembled %d bytes", scratch, headroom, len(got))
			}
		}
	}
}
