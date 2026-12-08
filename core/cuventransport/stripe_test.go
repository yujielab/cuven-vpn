package cuventransport

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
)

func stripeSession(seed byte) TLSSession {
	return TLSSession{
		Version: 0x0304, NegotiatedProtocol: h2Protocol, HandshakeComplete: true,
		ExportKeyingMaterial: func(label string, _ []byte, length int) ([]byte, error) {
			sum := sha256.Sum256(append([]byte{seed}, label...))
			return bytes.Repeat(sum[:], 1+length/len(sum))[:length], nil
		},
	}
}

func TestStripeJoinToken(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	first, joiner, other := stripeSession(1), stripeSession(2), stripeSession(3)
	k, err := NewStripeKey(key, first)
	if err != nil {
		t.Fatal(err)
	}
	header, err := k.JoinHeader(joiner)
	if err != nil {
		t.Fatal(err)
	}
	id, mac, ok := parseStripeJoin(header)
	if !ok || id != k.ID {
		t.Fatalf("parseStripeJoin(%q) = %x, %v", header, id, ok)
	}
	if !k.verifyJoin(joiner, mac) {
		t.Fatal("the joiner's own token does not verify")
	}
	if k.verifyJoin(other, mac) {
		t.Fatal("a token verifies on another TLS connection")
	}
	// Another relay key, or another first connection, gives another id and secret.
	for name, k2 := range map[string]func() (StripeKey, error){
		"key":   func() (StripeKey, error) { return NewStripeKey(bytes.Repeat([]byte{8}, KeySize), first) },
		"first": func() (StripeKey, error) { return NewStripeKey(key, other) },
	} {
		wrong, err := k2()
		if err != nil {
			t.Fatal(err)
		}
		if wrong.ID == k.ID || wrong.verifyJoin(joiner, mac) {
			t.Fatalf("a session with another %s accepts the token", name)
		}
	}
	for _, bad := range []string{"", "n=4", "j=", "j=AAAA", "j=" + header[2:] + "A", "x" + header} {
		if _, _, ok := parseStripeJoin(bad); ok {
			t.Fatalf("parseStripeJoin(%q) accepted", bad)
		}
	}
	for value, want := range map[string]int{"n=4": 4, " n=16 ": 16, "n=1": 0, "n=17": 0, "n=x": 0, "": 0, "j=abc": 0, "4": 0} {
		if got := StripeGrant(value); got != want {
			t.Fatalf("StripeGrant(%q) = %d, want %d", value, got, want)
		}
	}
	if StripeGrant(StripeRequest(6)) != 6 {
		t.Fatal("StripeRequest does not round trip")
	}
}

func TestStripeReader(t *testing.T) {
	big := bytes.Repeat([]byte{9}, MaxDatagramSize)
	var stream []byte
	stream = AppendStripeCapsule(stream, 7, []byte("first"))
	stream = appendDatagramCapsule(stream, []byte("plain"))
	stream = quicvarint.Append(stream, 0x21) // an unknown capsule is skipped
	stream = quicvarint.Append(stream, 3)
	stream = append(stream, 1, 2, 3)
	stream = AppendStripeCapsule(stream, 0xfffffffe, big)
	if n := len(AppendStripeCapsule(nil, 1, big)) - len(big); n != StripeCapsuleOverhead {
		t.Fatalf("capsule overhead %d, want %d", n, StripeCapsuleOverhead)
	}
	r := NewStripeReader(bytes.NewReader(stream))
	var scratch [MaxDatagramSize]byte
	for i, want := range []struct {
		envelope []byte
		seq      uint32
		numbered bool
	}{{[]byte("first"), 7, true}, {[]byte("plain"), 0, false}, {big, 0xfffffffe, true}} {
		envelope, seq, numbered, err := r.Next(scratch[:])
		if err != nil || !bytes.Equal(envelope, want.envelope) || seq != want.seq || numbered != want.numbered {
			t.Fatalf("capsule %d: %d bytes, seq %d, numbered %v, %v", i, len(envelope), seq, numbered, err)
		}
	}
	if _, _, _, err := r.Next(scratch[:]); err != io.EOF {
		t.Fatalf("after the last capsule: %v", err)
	}
	// Oversized and empty numbered capsules end the stream.
	for _, bad := range [][]byte{
		AppendStripeCapsule(nil, 1, bytes.Repeat([]byte{1}, MaxDatagramSize+9)),
		append(quicvarint.Append(quicvarint.Append(nil, stripeCapsule), 4), 0, 0, 0, 1),
	} {
		if _, _, _, err := NewStripeReader(bytes.NewReader(bad)).Next(scratch[:]); err == nil {
			t.Fatal("a malformed capsule was accepted")
		}
	}
}

// reseqSink collects what a Resequencer emits, as sequence numbers (each envelope is its number).
type reseqSink struct {
	mu  sync.Mutex
	got []uint32
}

func (s *reseqSink) emit(envelope []byte) {
	s.mu.Lock()
	s.got = append(s.got, binary.BigEndian.Uint32(envelope))
	s.mu.Unlock()
}

func (s *reseqSink) take() []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	got := s.got
	s.got = nil
	return got
}

func reseqEnvelope(seq uint32, size int) []byte {
	return binary.BigEndian.AppendUint32(make([]byte, 0, max(size, 4)), seq)[:max(size, 4)]
}

func equalSeqs(a []uint32, b ...uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestResequencerOrders(t *testing.T) {
	var sink reseqSink
	r := NewResequencer(sink.emit, 0, 1<<20)
	for _, seq := range []uint32{0, 2, 3, 1, 5, 5, 4, 6} { // 5 twice: the copy is dropped
		if err := r.Push(seq, reseqEnvelope(seq, 100)); err != nil {
			t.Fatal(err)
		}
	}
	if got := sink.take(); !equalSeqs(got, 0, 1, 2, 3, 4, 5, 6) {
		t.Fatalf("delivered %v", got)
	}
	if s := r.Stats(); s.Duplicates != 1 || s.Held != 3 || s.Skipped != 0 || s.Late != 0 {
		t.Fatalf("stats %+v", s)
	}
	// Three interleaved members, each in order, any interleaving: always the sender's order, nothing held at the end.
	const n = 20000
	rng := rand.New(rand.NewPCG(1, 2))
	lanes := make([][]uint32, 3)
	for seq := uint32(7); seq < n; seq++ {
		lane := rng.IntN(len(lanes))
		lanes[lane] = append(lanes[lane], seq)
	}
	for {
		var live []int
		for i, lane := range lanes {
			// A lane may run ahead only while its head is within reach of the slowest lane's head.
			if len(lane) > 0 {
				live = append(live, i)
			}
		}
		if len(live) == 0 {
			break
		}
		lowest := live[0]
		for _, i := range live {
			if lanes[i][0] < lanes[lowest][0] {
				lowest = i
			}
		}
		pick := live[rng.IntN(len(live))]
		if lanes[pick][0]-lanes[lowest][0] > 200 {
			pick = lowest
		}
		seq := lanes[pick][0]
		lanes[pick] = lanes[pick][1:]
		if err := r.Push(seq, reseqEnvelope(seq, 100)); err != nil {
			t.Fatal(err)
		}
	}
	got := sink.take()
	if len(got) != n-7 {
		t.Fatalf("delivered %d of %d", len(got), n-7)
	}
	for i, seq := range got {
		if seq != uint32(i)+7 {
			t.Fatalf("position %d holds %d", i, seq)
		}
	}
	if s := r.Stats(); s.Skipped != 0 || s.Late != 0 || s.MaxHeldBytes == 0 {
		t.Fatalf("stats %+v", s)
	}
	r.Close()
	if err := r.Push(n, reseqEnvelope(n, 4)); err != ErrStripeClosed {
		t.Fatalf("Push after Close: %v", err)
	}
}

func TestResequencerWraps(t *testing.T) {
	var sink reseqSink
	r := NewResequencer(sink.emit, 0, 1<<20)
	r.next = 0xfffffffe
	for _, seq := range []uint32{0xffffffff, 1, 0xfffffffe, 0, 2} {
		if err := r.Push(seq, reseqEnvelope(seq, 4)); err != nil {
			t.Fatal(err)
		}
	}
	if got := sink.take(); !equalSeqs(got, 0xfffffffe, 0xffffffff, 0, 1, 2) {
		t.Fatalf("delivered %v", got)
	}
}

func TestResequencerHoleTimeout(t *testing.T) {
	var sink reseqSink
	r := NewResequencer(sink.emit, 40*time.Millisecond, 1<<20)
	for _, seq := range []uint32{0, 2, 3, 5} { // 1 and 4 are missing
		if err := r.Push(seq, reseqEnvelope(seq, 4)); err != nil {
			t.Fatal(err)
		}
	}
	if got := sink.take(); !equalSeqs(got, 0) {
		t.Fatalf("delivered %v before the timeout", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	var got []uint32
	for len(got) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		got = append(got, sink.take()...)
	}
	// One timeout releases 2 and 3; the wait starts again for 4, then 5 follows.
	if !equalSeqs(got, 2, 3, 5) {
		t.Fatalf("delivered %v after the timeouts", got)
	}
	// The envelope given up on arrives after all: delivered at once, late.
	if err := r.Push(1, reseqEnvelope(1, 4)); err != nil {
		t.Fatal(err)
	}
	if got := sink.take(); !equalSeqs(got, 1) {
		t.Fatalf("late envelope: %v", got)
	}
	if s := r.Stats(); s.Skipped != 2 || s.Late != 1 {
		t.Fatalf("stats %+v", s)
	}
	// A hole that fills in time costs nothing.
	for _, seq := range []uint32{7, 6} {
		if err := r.Push(seq, reseqEnvelope(seq, 4)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(80 * time.Millisecond)
	if got := sink.take(); !equalSeqs(got, 6, 7) {
		t.Fatalf("delivered %v", got)
	}
	if s := r.Stats(); s.Skipped != 2 {
		t.Fatalf("a filled hole was skipped: %+v", s)
	}
}

func TestResequencerBounds(t *testing.T) {
	var sink reseqSink
	// 1000-byte envelopes under a 10 kB bound: the eleventh held envelope forces the hole to be given up.
	r := NewResequencer(sink.emit, 0, 10_000)
	for seq := uint32(1); seq <= 11; seq++ {
		if err := r.Push(seq, reseqEnvelope(seq, 1000)); err != nil {
			t.Fatal(err)
		}
		if seq <= 10 && len(sink.take()) != 0 {
			t.Fatalf("released at %d, under the bound", seq)
		}
	}
	if got := sink.take(); len(got) != 11 || got[0] != 1 || got[10] != 11 {
		t.Fatalf("delivered %v", got)
	}
	if s := r.Stats(); s.Skipped != 1 || s.MaxHeldBytes != 11_000 {
		t.Fatalf("stats %+v", s)
	}
	// A number beyond the window releases what is held, in order, and restarts there.
	for _, seq := range []uint32{13, 14, 12 + stripeWindow + 5} {
		if err := r.Push(seq, reseqEnvelope(seq, 4)); err != nil {
			t.Fatal(err)
		}
	}
	if got := sink.take(); !equalSeqs(got, 13, 14, 12+stripeWindow+5) {
		t.Fatalf("delivered %v", got)
	}
	if err := r.Push(12+stripeWindow+6, reseqEnvelope(0, 4)); err != nil || len(sink.take()) != 1 {
		t.Fatal("the resequencer did not restart after the jump")
	}
}
