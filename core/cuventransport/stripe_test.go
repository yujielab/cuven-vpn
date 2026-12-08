package cuventransport

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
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
	header, err := k.JoinHeader(joiner, 130)
	if err != nil {
		t.Fatal(err)
	}
	if len(header) != 130 {
		t.Fatalf("a padded join value is %d bytes, want 130", len(header))
	}
	if short, _ := k.JoinHeader(joiner, 10); len(short) != 66 || short != header[:66] {
		t.Fatalf("an unpadded join value: %q", short)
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
	for _, bad := range []string{"", "n=4", "j=", "j=AAAA", "j=" + header[2:66] + "A", "x" + header, "v=1, sid=AAAA"} {
		if _, _, ok := parseStripeJoin(bad); ok {
			t.Fatalf("parseStripeJoin(%q) accepted", bad)
		}
	}
	// The grant: the relay's limit for a session granted stp, nothing otherwise.
	defer TCPStripeMembers.Store(TCPStripeMembers.Load())
	stp := NegSetOf(NegStp)
	for _, c := range []struct {
		limit int32
		bits  NegSet
		want  int
	}{{0, stp, 0}, {1, stp, 0}, {6, stp, 6}, {6, 0, 0}, {6, NegSetOf(NegEV4), 0}, {99, stp, StripeMaxMembers}} {
		TCPStripeMembers.Store(c.limit)
		if got := stripeGranted(c.bits); got != c.want {
			t.Fatalf("stripeGranted with -tcp-stripe=%d, bits %v: %d, want %d", c.limit, c.bits, got, c.want)
		}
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
	stream = AppendStripeNack(stream, []uint32{5, 0xffffffff})
	stream = AppendStripeEnd(stream)
	if n := len(AppendStripeCapsule(nil, 1, big)) - len(big); n != StripeCapsuleOverhead {
		t.Fatalf("capsule overhead %d, want %d", n, StripeCapsuleOverhead)
	}
	r := NewStripeReader(bytes.NewReader(stream))
	var scratch [MaxDatagramSize]byte
	for i, want := range []struct {
		payload []byte
		seq     uint32
		kind    StripeKind
	}{{[]byte("first"), 7, StripeNumbered}, {[]byte("plain"), 0, StripePlain}, {big, 0xfffffffe, StripeNumbered},
		{[]byte{0, 0, 0, 5, 0xff, 0xff, 0xff, 0xff}, 0, StripeNack}, {nil, 0, StripeEnd}} {
		payload, seq, kind, err := r.Next(scratch[:])
		if err != nil || !bytes.Equal(payload, want.payload) || seq != want.seq || kind != want.kind {
			t.Fatalf("capsule %d: %d bytes, seq %d, kind %v, %v", i, len(payload), seq, kind, err)
		}
	}
	var asked []uint32
	ParseStripeNack([]byte{0, 0, 0, 5, 0xff, 0xff, 0xff, 0xff, 9}, func(seq uint32) { asked = append(asked, seq) })
	if !equalSeqs(asked, 5, 0xffffffff) {
		t.Fatalf("ParseStripeNack: %v", asked)
	}
	if many := AppendStripeNack(nil, make([]uint32, 3*stripeNackMax)); len(many) != 1+2+4*stripeNackMax {
		t.Fatalf("an oversized request is %d bytes", len(many))
	}
	if _, _, _, err := r.Next(scratch[:]); err != io.EOF {
		t.Fatalf("after the last capsule: %v", err)
	}
	// Oversized and empty numbered capsules end the stream.
	for _, bad := range [][]byte{
		AppendStripeCapsule(nil, 1, bytes.Repeat([]byte{1}, MaxDatagramSize+9)),
		append(quicvarint.Append(quicvarint.Append(nil, stripeCapsule), 4), 0, 0, 0, 1),
		append(quicvarint.Append(quicvarint.Append(nil, stripeNackCapsule), 3), 0, 0, 1),
		quicvarint.Append(quicvarint.Append(nil, stripeNackCapsule), 0),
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

// TestStripeRelaxOrder: a striped session's version 4 codec opens an envelope that arrives after a later one (the
// resequencer gave up on it), which the plain TCP carrier's strict state refuses; a repeat is a replay either way.
func TestStripeRelaxOrder(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	session := v4Session("s", h2Protocol)
	bearer, _ := HTTPS2AuthorizationV4(key, session)
	c, err := NewHTTPS2CodecV4(key, session, bearer, &V4Requests{}, false)
	if err != nil {
		t.Fatal(err)
	}
	relaxed := c.WithSizePolicy(nil) // a copy shares the state, as the carriers' copies do
	c.StripeRelaxOrder()
	var sealed [][]byte
	for _, m := range []string{"a", "b", "c"} {
		p, err := c.Seal(ClientToServer, Data, []byte(m))
		if err != nil {
			t.Fatal(err)
		}
		sealed = append(sealed, p)
	}
	for _, i := range []int{0, 2, 1} {
		if _, payload, err := relaxed.Open(ClientToServer, sealed[i]); err != nil || string(payload) != string("abc"[i]) {
			t.Fatalf("envelope %d out of order: %q, %v", i, payload, err)
		}
	}
	for i, p := range sealed {
		if _, _, err := relaxed.Open(ClientToServer, p); !errors.Is(err, ErrV4Replay) {
			t.Fatalf("envelope %d a second time: %v", i, err)
		}
	}
	(*Codec)(nil).StripeRelaxOrder() // harmless
	v3, err := NewHTTPS2Codec(key, session)
	if err != nil {
		t.Fatal(err)
	}
	v3.StripeRelaxOrder() // version 3 keeps no order: nothing to do
}

// TestResequencerDropsCopies: below next, only a number that was given up on is delivered; anything else is the
// second copy of a repaired envelope.
func TestResequencerDropsCopies(t *testing.T) {
	var sink reseqSink
	r := NewResequencer(sink.emit, 0, 3000)
	for _, seq := range []uint32{0, 1, 0, 1, 3, 3} {
		if err := r.Push(seq, reseqEnvelope(seq, 1000)); err != nil {
			t.Fatal(err)
		}
	}
	if got := sink.take(); !equalSeqs(got, 0, 1) {
		t.Fatalf("delivered %v", got)
	}
	// 4, 5 and 6 overflow the 3000-byte bound: 2 is given up on.
	for _, seq := range []uint32{4, 5, 6} {
		_ = r.Push(seq, reseqEnvelope(seq, 1000))
	}
	if got := sink.take(); !equalSeqs(got, 3, 4, 5, 6) {
		t.Fatalf("delivered %v", got)
	}
	for _, seq := range []uint32{2, 2, 4} { // 2 late once; its copy and 4's are dropped
		_ = r.Push(seq, reseqEnvelope(seq, 1000))
	}
	if got := sink.take(); !equalSeqs(got, 2) {
		t.Fatalf("late delivery %v", got)
	}
	if s := r.Stats(); s.Duplicates != 5 || s.Late != 1 || s.Skipped != 1 {
		t.Fatalf("stats %+v", s)
	}
}

// TestResequencerAsksForRepair: a hole that lasts the delay is asked for once, with every number missing below
// what had arrived when the wait began (later holes wait for the next round); a hole that fills in time is not; an unanswered request is repeated only
// after stripeRepairGap.
func TestResequencerAsksForRepair(t *testing.T) {
	var sink reseqSink
	var mu sync.Mutex
	var asked [][]uint32
	r := NewResequencer(sink.emit, 0, 1<<20)
	r.SetNack(30*time.Millisecond, func(seqs []uint32) {
		mu.Lock()
		asked = append(asked, seqs)
		mu.Unlock()
	})
	requests := func() [][]uint32 {
		mu.Lock()
		defer mu.Unlock()
		got := asked
		asked = nil
		return got
	}
	push := func(seqs ...uint32) {
		t.Helper()
		for _, seq := range seqs {
			if err := r.Push(seq, reseqEnvelope(seq, 4)); err != nil {
				t.Fatal(err)
			}
		}
	}
	push(0, 2, 1) // the hole at 1 fills at once
	time.Sleep(60 * time.Millisecond)
	if got := requests(); len(got) != 0 {
		t.Fatalf("asked for %v although the hole filled", got)
	}
	push(4) // 3 is missing: the wait begins
	time.Sleep(15 * time.Millisecond)
	push(5, 8, 10) // 6, 7 and 9 went missing later: not old enough at the first request
	time.Sleep(25 * time.Millisecond)
	got := requests()
	if len(got) != 1 || !equalSeqs(got[0], 3) {
		t.Fatalf("first request %v, want [3]", got)
	}
	time.Sleep(40 * time.Millisecond)
	if got := requests(); len(got) != 1 || !equalSeqs(got[0], 6, 7, 9) {
		t.Fatalf("second request %v, want [6 7 9]", got)
	}
	push(3) // one repair arrives; 6, 7 and 9 stay missing and are asked for again after the gap
	if got := sink.take(); !equalSeqs(got, 0, 1, 2, 3, 4, 5) {
		t.Fatalf("delivered %v", got)
	}
	time.Sleep(stripeRepairGap + 50*time.Millisecond)
	var again []uint32
	for _, seqs := range requests() {
		again = append(again, seqs...)
	}
	if !equalSeqs(again, 6, 7, 9) {
		t.Fatalf("repeated request %v, want [6 7 9]", again)
	}
	push(6, 7, 9)
	if got := sink.take(); !equalSeqs(got, 6, 7, 8, 9, 10) {
		t.Fatalf("delivered %v", got)
	}
	time.Sleep(60 * time.Millisecond)
	if got := requests(); len(got) != 0 {
		t.Fatalf("asked for %v with nothing missing", got)
	}
	if s := r.Stats(); s.Nacked != 7 || s.Skipped != 0 {
		t.Fatalf("stats %+v", s)
	}
	r.Close()
}

// TestStripeSenderRepairs: a repair request sends the named envelopes again under their numbers, ahead of the
// queue and on another member than the one that carried them, unless no other takes them in time; an envelope that
// left the ring, or one just repaired, is not sent again.
func TestStripeSenderRepairs(t *testing.T) {
	wakes := 0
	s := NewStripeSender(func() { wakes++ })
	a, b := new(int), new(int) // two members
	var wire []byte
	for i := range 3 {
		wire = s.Number(wire, []byte{byte('a' + i)}, a)
	}
	read := func(stream []byte) (seqs []uint32, payloads []string, kinds []StripeKind) {
		r := NewStripeReader(bytes.NewReader(stream))
		var scratch [MaxDatagramSize]byte
		for {
			payload, seq, kind, err := r.Next(scratch[:])
			if err != nil {
				return
			}
			seqs, payloads, kinds = append(seqs, seq), append(payloads, string(payload)), append(kinds, kind)
		}
	}
	if seqs, payloads, _ := read(wire); !equalSeqs(seqs, 0, 1, 2) || payloads[2] != "c" {
		t.Fatalf("numbered %v %q", seqs, payloads)
	}
	if s.Pending(a) || s.Pending(b) || len(s.Control(nil, a)) != 0 {
		t.Fatal("control work before any request")
	}
	s.Repair(AppendStripeNack(nil, []uint32{1, 7})[2:]) // 7 was never sent
	if wakes == 0 {
		t.Fatal("a repair did not wake a writer")
	}
	if s.Pending(a) || len(s.Control(nil, a)) != 0 {
		t.Fatal("the member that carried the original took its repair at once")
	}
	if !s.Pending(b) {
		t.Fatal("no repair for the other member")
	}
	if seqs, payloads, kinds := read(s.Control(nil, b)); !equalSeqs(seqs, 1) || payloads[0] != "b" || kinds[0] != StripeNumbered {
		t.Fatalf("repair %v %q %v", seqs, payloads, kinds)
	}
	if s.Pending(b) {
		t.Fatal("the repair was not removed")
	}
	s.Repair(AppendStripeNack(nil, []uint32{1})[2:]) // again at once: refused
	if s.Pending(b) {
		t.Fatal("an envelope was repaired twice within the gap")
	}
	// With no other member taking it, the original's member carries the repair after stripeAvoid.
	s.Repair(AppendStripeNack(nil, []uint32{2})[2:])
	time.Sleep(stripeAvoid + 10*time.Millisecond)
	if seqs, _, _ := read(s.Control(nil, a)); !equalSeqs(seqs, 2) {
		t.Fatalf("the waiting repair: %v", seqs)
	}
	// A request for the other side goes to any member.
	s.Request([]uint32{40, 41})
	if seqs, payloads, kinds := read(s.Control(nil, a)); len(kinds) != 1 || kinds[0] != StripeNack || len(payloads[0]) != 8 || seqs[0] != 0 {
		t.Fatalf("request capsule %v %q %v", seqs, payloads, kinds)
	}
	// An envelope pushed out of the ring cannot be repaired.
	for range stripeRing {
		s.Number(nil, []byte("x"), b)
	}
	s.Repair(AppendStripeNack(nil, []uint32{0})[2:])
	if s.Pending(a) || s.Pending(b) {
		t.Fatal("an envelope that left the ring was repaired")
	}
	if resent, nacks := s.Counts(); resent != 2 || nacks != 1 {
		t.Fatalf("counts %d %d", resent, nacks)
	}
}

// TestStripeJudge: the adaptive rule's reading of one connection. Retransmissions with the round trip near its
// minimum are the path's loss; retransmissions after the round trip rose are the connection filling its own
// bottleneck and do not count; the window forgets after stripeLossWindow samples.
func TestStripeJudge(t *testing.T) {
	sample := func(ms int, out, retrans uint64) StripeSample {
		return StripeSample{SRTT: time.Duration(ms) * time.Millisecond, Out: out, Retrans: retrans}
	}
	var random StripeJudge
	var out, retrans uint64
	for i, ms := range []int{80, 95, 99, 84, 127} { // 3 % loss at 80 ms: the round trip stays within 1.5 x 80 + 10
		out, retrans = random.Add(sample(ms, uint64(100*(i+1)), uint64(3*(i+1))))
	}
	if out != 400 || retrans != 12 || !StripeLossy(out, retrans) {
		t.Fatalf("random loss: %d sent, %d retransmitted in the window", out, retrans)
	}
	var queued StripeJudge
	for i, ms := range []int{80, 120, 150, 158, 90} { // a drop-tail queue filled, then the loss
		out, retrans = queued.Add(sample(ms, uint64(1000*(i+1)), uint64(10*i)))
	}
	if out != 4000 || retrans != 0 || StripeLossy(out, retrans) {
		t.Fatalf("congestion loss counted: %d sent, %d retransmitted", out, retrans)
	}
	// Four quiet samples later the queue has left the window, and loss counts again.
	for i := range 4 {
		out, retrans = queued.Add(sample(82, uint64(5000+1000*(i+1)), uint64(40+20*(i+1))))
	}
	if out != 4000 || retrans != 80 || !StripeLossy(out, retrans) {
		t.Fatalf("after the queue left the window: %d sent, %d retransmitted", out, retrans)
	}
	// The slack covers a short path's jitter; the rule needs traffic and a share of loss.
	var short StripeJudge
	short.Add(sample(5, 0, 0))
	if _, retrans = short.Add(sample(17, 100, 5)); retrans != 5 {
		t.Fatal("a 5 ms path's jitter read as a queue")
	}
	if _, retrans = short.Add(sample(30, 200, 9)); retrans != 0 {
		t.Fatal("a 5 ms path at 30 ms not read as a queue")
	}
	for _, c := range []struct {
		out, retrans uint64
		want         bool
	}{{19, 19, false}, {20, 1, true}, {1000, 4, false}, {1000, 5, true}, {0, 0, false}} {
		if StripeLossy(c.out, c.retrans) != c.want {
			t.Fatalf("StripeLossy(%d, %d) = %v", c.out, c.retrans, !c.want)
		}
	}
}

// TestStripeHint: the relay's loss report is one empty capsule, queued once however often the rule fires before a
// writer takes it.
func TestStripeHint(t *testing.T) {
	s := NewStripeSender(func() {})
	s.Hint()
	s.Hint()
	wire := s.Control(nil, new(int))
	r := NewStripeReader(bytes.NewReader(wire))
	var scratch [MaxDatagramSize]byte
	if _, _, kind, err := r.Next(scratch[:]); err != nil || kind != StripeHint {
		t.Fatalf("first capsule: kind %v, %v", kind, err)
	}
	if _, _, _, err := r.Next(scratch[:]); err != io.EOF {
		t.Fatalf("a second hint was queued: %v", err)
	}
	s.Hint()
	if len(s.Control(nil, new(int))) != len(wire) {
		t.Fatal("no hint after the first was taken")
	}
}

// TestStripeEvidence: one burst of lossy samples (a connection's own overshoot) is not a lossy path; lossy samples
// that keep coming for a second and a half are, and the verdict ends with them.
func TestStripeEvidence(t *testing.T) {
	start := time.Unix(1000, 0)
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	var burst StripeEvidence
	for ms := 0; ms <= 1250; ms += 250 { // six lossy samples in a row: 1.25 s
		if burst.Note(true, at(ms)) {
			t.Fatalf("a burst of %d ms counted as a lossy path", ms)
		}
	}
	for ms := 1500; ms <= 6000; ms += 250 {
		if burst.Note(false, at(ms)) {
			t.Fatal("a verdict without a lossy sample")
		}
	}
	if burst.Note(true, at(6250)) || burst.Note(true, at(6500)) {
		t.Fatal("the burst was remembered past the window")
	}
	var random StripeEvidence // 1 % loss on a slow connection: a lossy sample now and then
	verdicts := 0
	for ms := 0; ms <= 5000; ms += 250 {
		lossy := ms%750 == 0
		if random.Note(lossy, at(ms)) {
			if ms < 1500 {
				t.Fatalf("a verdict after %d ms", ms)
			}
			verdicts++
		}
	}
	if verdicts < 4 {
		t.Fatalf("%d verdicts in 5 s of steady loss", verdicts)
	}
}

// TestStripeDemand: envelopes waiting at any of the last four samples count as demand.
func TestStripeDemand(t *testing.T) {
	var d StripeDemand
	for i, c := range []struct{ waiting, want bool }{{false, false}, {true, true}, {false, true}, {false, true},
		{false, true}, {false, false}, {false, false}, {true, true}} {
		if got := d.Note(c.waiting); got != c.want {
			t.Fatalf("sample %d: demand %v, want %v", i, got, c.want)
		}
	}
}
