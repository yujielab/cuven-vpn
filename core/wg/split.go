package wg

import (
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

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
	// maxSplitTotal is the largest reassembled payload: the largest WireGuard message the tunnel produces fits two
	// envelope payloads (wire's amendment 3).
	maxSplitTotal = 2 * cuventransport.MaxPayloadSize
)

// splitPieces returns the two pieces payload is split into: piece 0 is the larger half.
func splitPieces(payload []byte) (first, second []byte) {
	half := (len(payload) + 1) / 2
	return payload[:half], payload[half:]
}

// splitExpiry is how long a half waits for the other at smoothed RTT srtt.
func splitExpiry(srtt time.Duration) time.Duration {
	return min(max(2*srtt, splitMinExpiry), splitMaxExpiry)
}

// splitReassembler joins the halves of Split envelopes of one carrier session, in memory only; safe for concurrent
// use.
type splitReassembler struct {
	mu      sync.Mutex
	pending map[uint16]*splitEntry
	// incomplete counts pairs given up (expired or evicted); the carrier manager adds it to SplitsIncomplete.
	incomplete uint64
}

type splitEntry struct {
	pieces  [2][]byte
	have    [2]bool
	expires time.Time
	added   time.Time
}

func newSplitReassembler() *splitReassembler {
	return &splitReassembler{pending: make(map[uint16]*splitEntry)}
}

// add takes one piece (id, index of count) received at now. When it completes its pair it appends the payload
// (piece 0 ‖ piece 1) to dst and returns it with true. A piece already held, a malformed piece or a pair over
// maxSplitTotal is dropped.
func (r *splitReassembler) add(id uint16, index, count int, piece []byte, now time.Time, srtt time.Duration, dst []byte) ([]byte, bool) {
	if count != 2 || index < 0 || index >= count || len(piece) == 0 || len(piece) > cuventransport.MaxPayloadSize {
		return dst, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked(now)
	e, ok := r.pending[id]
	if !ok {
		if len(r.pending) >= maxSplitPending {
			r.evictOldestLocked()
		}
		e = &splitEntry{added: now, expires: now.Add(splitExpiry(srtt))}
		r.pending[id] = e
	}
	if e.have[index] {
		return dst, false // a duplicate piece; a replayed one never gets here (the codec's replay window)
	}
	other := e.pieces[1-index]
	if e.have[1-index] && len(other)+len(piece) > maxSplitTotal {
		delete(r.pending, id)
		r.incomplete++
		return dst, false
	}
	e.pieces[index] = append([]byte(nil), piece...)
	e.have[index] = true
	if !e.have[0] || !e.have[1] {
		return dst, false
	}
	delete(r.pending, id)
	dst = append(dst, e.pieces[0]...)
	return append(dst, e.pieces[1]...), true
}

func (r *splitReassembler) expireLocked(now time.Time) {
	for id, e := range r.pending {
		if !now.Before(e.expires) {
			delete(r.pending, id)
			r.incomplete++
		}
	}
}

func (r *splitReassembler) evictOldestLocked() {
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

// incompleteCount returns the pairs given up so far.
func (r *splitReassembler) incompleteCount() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.incomplete
}
