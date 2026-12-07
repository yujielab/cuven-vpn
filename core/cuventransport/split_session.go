package cuventransport

import (
	"sync"
	"sync/atomic"
	"time"
)

// SplitShape is how a message is split (a process-wide lab switch for decide's classifier arms; never set by the
// app).
type SplitShape int32

const (
	// SplitRoom: piece 0 fills the datagram room, piece 1 holds the remainder; both padded by policy (lead decision
	// (b)). The default.
	SplitRoom SplitShape = iota
	// SplitOff: never ask for or use spl; oversize envelopes take the capsule path.
	SplitOff
	// SplitEqual: two halves of about the same length, each sealed with the room as its maximum (lab only).
	SplitEqual
	// SplitAdaptive: SplitRoom's pieces, but only while the datagram room is transiently below an envelope (it
	// changed within the last SplitSettle: PMTUD still searching, or a drop); a room that has stayed the same that long
	// sends oversize envelopes on the capsule path again, which packs them into full QUIC packets (SplitGate).
	SplitAdaptive
)

var splitShape atomic.Int32

// SetSplitShape sets the shape for split envelopes sent from now on, in this process (lab and tests).
func SetSplitShape(s SplitShape) { splitShape.Store(int32(s)) }

// CurrentSplitShape returns the shape set by SetSplitShape (SplitRoom by default).
func CurrentSplitShape() SplitShape { return SplitShape(splitShape.Load()) }

// SplitSender numbers the split messages one side of one carrier session sends: ids are sequential per carrier
// session, as the peer's SplitReassembler assumes (R3). Create one with each carrier session's reassembler, never
// share one between sessions. The zero value starts at id 0.
type SplitSender struct {
	next atomic.Uint32
}

// NextID returns the next split id.
func (s *SplitSender) NextID() uint16 { return uint16(s.next.Add(1) - 1) }

// SealSplitPair seals message as two Split envelopes in direction, each at most room bytes (the DATAGRAM room
// after the request's prefix): with SplitRoom piece 0 fills the room and piece 1 holds the remainder; with
// SplitEqual the halves are about equal. Each piece is sealed with room as its maximum, so padding never takes it
// over the room. ok is false (send the message the old way: a Data envelope, its capsule fallback) under SplitOff,
// when the message fits one piece, needs more than two, or a sealed piece would still exceed the room (R1); an id
// taken for a pair that is not returned is skipped, which keeps the ids increasing.
func SealSplitPair(c *Codec, direction Direction, ids *SplitSender, message []byte, room int) (first, second []byte, ok bool, err error) {
	return SealSplitPairHeadroom(c, direction, ids, message, room, 0)
}

// SealSplitPairHeadroom is SealSplitPair with headroom bytes of room in front of each envelope (a sealed writer's
// framing, as SealLimitHeadroom); the envelopes after the room are SealSplitPair's.
func SealSplitPairHeadroom(c *Codec, direction Direction, ids *SplitSender, message []byte, room, headroom int) (first, second []byte, ok bool, err error) {
	maxPiece := c.SplitPiece(room)
	var a, b []byte
	switch CurrentSplitShape() {
	case SplitRoom, SplitAdaptive:
		a, b, ok = SplitPieces(message, maxPiece)
	case SplitEqual:
		half := (len(message) + 1) / 2
		if ok = len(message) > maxPiece && half <= maxPiece && half < len(message); ok {
			a, b = message[:half], message[half:]
		}
	}
	if !ok {
		return nil, nil, false, nil
	}
	id := ids.NextID()
	// The pieces' payloads are built in scratch (hot path: no allocation per piece); the codec copies them.
	var scratch *[splitScratchSize]byte
	if SplitScratch {
		scratch = splitScratches.Get().(*[splitScratchSize]byte)
		defer splitScratches.Put(scratch)
	}
	piece := func(index uint8, p []byte) []byte {
		if scratch == nil || SplitHeader+len(p) > len(scratch) {
			return AppendSplit(nil, id, index, p)
		}
		return AppendSplit(scratch[:0], id, index, p)
	}
	if first, err = sealSplit(c, direction, piece(0, a), room, headroom); err != nil {
		return nil, nil, false, err
	}
	if second, err = sealSplit(c, direction, piece(1, b), room, headroom); err != nil {
		return nil, nil, false, err
	}
	if len(first)-headroom > room || len(second)-headroom > room {
		return nil, nil, false, nil
	}
	return first, second, true, nil
}

const splitScratchSize = SplitHeader + SplitMaxMessage/SplitCount + 1

// splitScratches hold Split piece payloads while they are sealed (the codec copies them).
var splitScratches = sync.Pool{New: func() any { return new([splitScratchSize]byte) }}

// SplitScratch (hot path, on by default) builds a Split piece's payload in a scratch array instead of a fresh slice.
// The envelopes are the same either way.
var SplitScratch = true

// sealSplit seals one Split payload, with headroom bytes of room in front when headroom > 0 (SealLimitHeadroom).
func sealSplit(c *Codec, direction Direction, payload []byte, room, headroom int) ([]byte, error) {
	if headroom > 0 {
		return c.SealLimitHeadroom(headroom, direction, Split, payload, room)
	}
	return c.SealLimit(direction, Split, payload, room)
}

// Split envelopes (DESIGN19 throughput option C, kind 10 `Split`, NEG bit `spl`; envelope by wire, REGISTRY §1/§2):
// a Data envelope that would not fit the current QUIC datagram room is sent as two Split envelopes, each one
// DATAGRAM, instead of a DATAGRAM capsule on the reliable request stream. Loss then stays plain loss, as with
// WireGuard over UDP: no head-of-line delay, no flow control. A lost half is a lost inner packet (no
// retransmission), counted in SplitsIncomplete. Nothing is persisted.

const (
	// maxSplitPending bounds the pairs awaiting their other half per carrier session: at most 32 × 2 pieces of a
	// datagram each, about 46 KiB.
	maxSplitPending = 32
	// splitMinExpiry and splitMaxExpiry bound how long a half waits for the other: max(2 × srtt, 200 ms), at most
	// 1 s, so a srtt spike cannot keep the pending set alive for long (wire's amendment 4).
	splitMinExpiry = 200 * time.Millisecond
	splitMaxExpiry = time.Second
	// splitRecent is how many completed ids are remembered: a late piece of a completed message is dropped
	// instead of opening an entry that would expire as incomplete (R3). A legitimate reuse of an id needs the u16
	// to wrap, 65,536 messages later.
	splitRecent = 8
	// splitWindow is how far (in split ids, RFC 1982 serial arithmetic on the u16) a pending half or a remembered
	// completed id may fall behind the newest id seen before it is dropped. Reordering never spans 1024 split
	// messages, while an id comes round again only after 65,536, so a stale half always dies before its id is
	// reused, whatever the rate and the message lengths (R3: equal-length messages defeat the length rule alone).
	splitWindow = 1024
)

// splitExpiry is how long a half waits for the other at smoothed RTT srtt.
func splitExpiry(srtt time.Duration) time.Duration {
	return min(max(2*srtt, splitMinExpiry), splitMaxExpiry)
}

// SplitReassembler joins the halves of Split envelopes of one carrier session, in memory only; safe for concurrent
// use. It relies on the peer assigning split ids SEQUENTIALLY per carrier session (wire's SplitPieces contract: id
// increments per direction and session): the serial-distance expiry and the recent-completed ring assume it (R3: no
// loss across a wrap with sequential ids; random ids would let the ring drop about 8 in 65,536 new messages). The
// sender in this package assigns them that way (wiring commit, with its test).
type SplitReassembler struct {
	mu      sync.Mutex
	pending map[uint16]*splitEntry
	// incomplete counts pairs given up (expired, evicted, or replaced after an id wrap); the carrier adds it to
	// SplitIncomplete.
	incomplete uint64
	// recent holds the last splitRecent completed ids (a ring; next is the slot to overwrite).
	recent        [splitRecent]uint16
	nrecent, next int
	// newest is the newest split id seen (serial arithmetic), once seen is set.
	newest uint16
	seen   bool
	// candidate is a far id the tracker may move to (hasCandidate); chainLast is the newest id of the consecutive
	// pieces confirming it, confirmations how many there were, and backward whether it lies behind the newest id.
	candidate, chainLast uint16
	hasCandidate         bool
	backward             bool
	confirmations        int
	// lastNear is when a piece within the window of the newest id last arrived: a move back also needs the current
	// region silent for splitMaxExpiry (R3: an in-order burst of held-back old messages, from a radio's HARQ or a
	// Wi-Fi block ack, confirms any fixed count, while a restarted sender falls silent in the old region).
	lastNear time.Time
}

// splitConfirmAhead and splitConfirmBehind are how many consecutive pieces with strictly increasing ids near a far
// candidate move the tracker there: one for a jump ahead (a restarted sender); more for a move back, which a correct
// sender never causes (its counter lives with the reassembler, per carrier session) and which the two halves of
// held-back old messages must not fake (R3).
const (
	splitConfirmAhead  = 1
	splitConfirmBehind = 8
)

// splitBehind is how far id is behind newest in u16 serial arithmetic (negative when ahead). A distance of exactly
// 32768 reads as ahead (int16 of -32768): deterministic, and never reached by a sequential sender.
func splitBehind(newest, id uint16) int { return int(int16(newest - id)) }

type splitEntry struct {
	pieces  [2][]byte
	have    [2]bool
	expires time.Time
	added   time.Time
}

func NewSplitReassembler() *SplitReassembler {
	return &SplitReassembler{pending: make(map[uint16]*splitEntry)}
}

// Add takes one piece (id, index of count) received at now. When it completes its pair it appends the payload
// (piece 0 ‖ piece 1) to dst and returns it with true. A piece already held, a piece of a recently completed id or
// a malformed piece is dropped. A replayed or duplicated DATAGRAM never reaches it: QUIC discards a packet number it
// has seen (envelopes have no window of their own, runSession),
// so the recent ids only matter for a sender reusing an id; without them a late piece would open an entry that
// over-counts incomplete.
func (r *SplitReassembler) Add(id uint16, index, count int, piece []byte, now time.Time, srtt time.Duration, dst []byte) ([]byte, bool) {
	if count != 2 || index < 0 || index >= count || len(piece) == 0 || len(piece) > MaxPayloadSize {
		return dst, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch d := splitBehind(r.newest, id); {
	case !r.seen:
		r.newest, r.seen, r.lastNear = id, true, now
	case d > splitWindow || d < -splitWindow:
		// Far from the newest id, either way: a piece the path held back past the window (a radio retransmission,
		// ECMP), one stray piece, or the peer's sequence restarted (a lifetime mismatch). The piece costs only itself
		// (counted incomplete) and nothing moves, unless the very next piece lands near it too: then the sequence
		// really moved, and the tracker follows (pending halves given up). R3: resetting on a single late piece, and
		// back on the next current one, was sustained loss under ordinary reordering.
		r.incomplete++ // this piece costs itself, whatever follows
		switch {
		case r.hasCandidate && id == r.chainLast:
			return dst, false // the other half of the same message: never a confirmation
		case r.hasCandidate && splitBehind(id, r.chainLast) > 0 && splitBehind(id, r.candidate) <= splitWindow:
			r.chainLast = id
			r.confirmations++
		default:
			r.candidate, r.chainLast, r.hasCandidate, r.backward, r.confirmations = id, id, true, d > 0, 0
			return dst, false
		}
		need := splitConfirmAhead
		if r.backward {
			need = splitConfirmBehind
		}
		if r.confirmations < need || r.backward && now.Sub(r.lastNear) < splitMaxExpiry {
			return dst, false
		}
		r.incomplete-- // the confirming piece is kept: it starts the new region
		r.incomplete += uint64(len(r.pending))
		clear(r.pending)
		r.nrecent, r.next = 0, 0
		r.newest, r.hasCandidate, r.lastNear = id, false, now
	case d < 0:
		r.newest, r.hasCandidate, r.lastNear = id, false, now
	default:
		r.hasCandidate, r.lastNear = false, now
	}
	r.expireLocked(now)
	if r.recentLocked(id) {
		return dst, false
	}
	e, ok := r.pending[id]
	if !ok {
		if len(r.pending) >= maxSplitPending {
			r.evictOldestLocked()
		}
		e = &splitEntry{added: now, expires: now.Add(splitExpiry(srtt))}
		r.pending[id] = e
	}
	if e.have[index] {
		return dst, false // a duplicate piece; a replayed DATAGRAM never gets here (QUIC's packet numbers)
	}
	if e.have[1-index] && !splitPair(index, piece, e.pieces[1-index]) {
		// A stale half of an earlier message under the same id (the id rules above make this rare; this is the second
		// check). Piece 0 fills the datagram room and piece 1 holds the remainder (lead decision (b)), so piece 0 is
		// never shorter than piece 1: a pair that breaks that was never one message, and the new piece replaces the
		// stale entry instead of joining it.
		r.incomplete++
		e = &splitEntry{added: now, expires: now.Add(splitExpiry(srtt))}
		r.pending[id] = e
	}
	e.pieces[index] = append([]byte(nil), piece...)
	e.have[index] = true
	if !e.have[0] || !e.have[1] {
		return dst, false
	}
	delete(r.pending, id)
	r.recent[r.next] = id
	r.next = (r.next + 1) % splitRecent
	r.nrecent = min(r.nrecent+1, splitRecent)
	dst = append(dst, e.pieces[0]...)
	return append(dst, e.pieces[1]...), true
}

// splitPair reports whether piece (at index) and other could be the two pieces of one split message: piece 0 fills
// the room and piece 1 is the remainder, so piece 0 is at least as long as piece 1.
func splitPair(index int, piece, other []byte) bool {
	first, second := piece, other
	if index == 1 {
		first, second = other, piece
	}
	return len(first) >= len(second)
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (r *SplitReassembler) recentLocked(id uint16) bool {
	for _, done := range r.recent[:r.nrecent] {
		if done == id {
			return true
		}
	}
	return false
}

func (r *SplitReassembler) expireLocked(now time.Time) {
	for id, e := range r.pending {
		if !now.Before(e.expires) || splitBehind(r.newest, id) > splitWindow {
			delete(r.pending, id)
			r.incomplete++
		}
	}
	// A remembered completed id leaves the ring by distance too, so it can never swallow a fresh piece after a wrap.
	var kept [splitRecent]uint16
	n := 0
	for _, done := range r.recent[:r.nrecent] {
		if splitBehind(r.newest, done) <= splitWindow {
			kept[n] = done
			n++
		}
	}
	if n != r.nrecent {
		r.recent, r.nrecent, r.next = kept, n, n%splitRecent
	}
}

func (r *SplitReassembler) evictOldestLocked() {
	var oldest uint16
	var at time.Time
	first := true
	for id, e := range r.pending {
		if first || e.added.Before(at) {
			oldest, at, first = id, e.added, false
		}
	}
	if !first {
		delete(r.pending, oldest)
		r.incomplete++
	}
}

// Incomplete returns the pairs given up so far.
func (r *SplitReassembler) Incomplete() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.incomplete
}

// SplitSettle is how long the datagram room must stay the same before SplitAdaptive treats a room below an envelope
// as the path's own (a lasting MTU limit), not PMTUD's search or a drop: the longer of 2 s and 10 smoothed RTTs.
func SplitSettle(srtt time.Duration) time.Duration { return max(2*time.Second, 10*srtt) }

// SplitGate decides, for one carrier session's sender, whether an envelope too large for the room goes as a Split
// pair (true) or on the capsule path (false). Under any shape but SplitAdaptive it always splits. It is safe for
// concurrent use.
type SplitGate struct {
	mu    sync.Mutex
	room  int
	since time.Time
}

// Split reports whether to split now, given the current room and smoothed RTT.
func (g *SplitGate) Split(room int, now time.Time, srtt time.Duration) bool {
	if CurrentSplitShape() != SplitAdaptive {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if room != g.room || g.since.IsZero() {
		g.room, g.since = room, now
		return true
	}
	return now.Sub(g.since) < SplitSettle(srtt)
}
