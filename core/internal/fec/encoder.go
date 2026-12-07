package fec

import (
	"encoding/binary"
	"slices"
)

// Encoder makes the repairs of one direction. Not safe for concurrent use.
type Encoder struct {
	cfg    Config
	maxSym int // the current symbol limit (SetMaxRepair)
	// slots hold the last Window sources by seq % MaxWindow, each as its symbol (2-byte length, then the packet).
	slots [MaxWindow]encSlot
	// newest is the last seq added or skipped; have is false until the first.
	newest uint32
	have   bool
	// since counts protected sources since the last burst; due counts repairs owed.
	since, due int
	id         byte

	// Added counts protected sources, Skipped sources sent unprotected (Skip, or over the size limit), Repairs the
	// repairs made, Stale seqs that did not advance (ignored), Dropped sources taken out of later repairs (Drop).
	Added, Skipped, Repairs, Stale, Dropped uint64
}

type encSlot struct {
	used bool
	seq  uint32
	n    int // symbol length (2 + packet)
	sym  [MaxSymbol]byte
}

// NewEncoder returns an encoder for cfg.
func NewEncoder(cfg Config) (*Encoder, error) {
	if err := cfg.valid(); err != nil {
		return nil, err
	}
	return &Encoder{cfg: cfg, maxSym: cfg.maxRepair() - RepairHeaderSize}, nil
}

// SetMaxRepair changes the largest repair (header included, 77–MaxRepair) for what follows: sources over the new
// limit are not protected, and repairs cover only the window's sources that fit it (their mask says which). It
// reports false, changing nothing, for a size out of range.
func (e *Encoder) SetMaxRepair(n int) bool {
	if n < minRepair || n > MaxRepair {
		return false
	}
	e.maxSym = n - RepairHeaderSize
	return true
}

// SetSchedule changes how many repairs follow how many sources, for what follows (the window stays): the tunnel
// sizes the overhead to the loss it measures. step 0 turns repairs off: sources are still kept, so a later burst
// covers them, but none is owed (a clean path costs no extra bytes). It reports false, changing nothing, for a
// schedule the config's window cannot carry (1 ≤ step ≤ Window, 1 ≤ repairs ≤ 16, repairs·Window ≥ 2·step).
func (e *Encoder) SetSchedule(step, repairs int) bool {
	if step == 0 {
		if repairs != 0 {
			return false
		}
		// Off: the pending sources are not given a burst (a loss among them is left to the caller's ARQ), and
		// sources added while off are kept but never pending, so a burst after turning back on covers them only
		// once a new source arrives. The config is then Step 0 / Repairs 0, which only Off and the guards read.
		e.cfg.Step, e.cfg.Repairs, e.since = 0, 0, 0
		return true
	}
	c := e.cfg
	c.Step, c.Repairs = step, repairs
	if c.valid() != nil {
		return false
	}
	e.cfg = c
	return true
}

// Off reports whether repairs are off (SetSchedule(0, 0)).
func (e *Encoder) Off() bool { return e.cfg.Step == 0 }

// advance makes seq the newest, or reports false for a seq that does not advance.
func (e *Encoder) advance(seq uint32) bool {
	if e.have && int32(seq-e.newest) <= 0 {
		e.Stale++
		return false
	}
	e.have, e.newest = true, seq
	e.slots[seq%MaxWindow].used = false
	return true
}

// Add takes a source packet the caller sent as seq (seqs increase, wrapping, by serial-number arithmetic) and
// returns the repairs now owed: call NextRepair that many times. A packet over the size limit is sent unprotected,
// as Skip.
func (e *Encoder) Add(seq uint32, pkt []byte) int {
	if !e.advance(seq) {
		return e.due
	}
	if 2+len(pkt) > e.maxSym {
		e.Skipped++
		return e.due
	}
	s := &e.slots[seq%MaxWindow]
	s.used, s.seq, s.n = true, seq, 2+len(pkt)
	binary.BigEndian.PutUint16(s.sym[:], uint16(len(pkt)))
	copy(s.sym[2:], pkt)
	e.Added++
	if e.cfg.Step == 0 {
		return e.due
	}
	if e.since++; e.since >= e.cfg.Step {
		e.since = 0
		e.due += e.cfg.Repairs
	}
	return e.due
}

// Skip records that seq was sent (or dropped by the caller's own queue) without protection: repairs never cover
// it, and the decoder, seeing it absent from a repair's mask, does not report it missing.
func (e *Encoder) Skip(seq uint32) {
	if e.advance(seq) {
		e.Skipped++
	}
}

// Drop takes a source already added out of later repairs (the sender's own queue dropped it after sealing: repairs
// must not heal our own congestion drops). Repairs already made still cover it. A seq no longer in the window is
// ignored. It reports whether the source was in the window.
func (e *Encoder) Drop(seq uint32) bool {
	s := &e.slots[seq%MaxWindow]
	if !s.used || s.seq != seq {
		return false
	}
	s.used = false
	e.Dropped++
	return true
}

// covered reports whether slot s is one of the newest Window seqs and fits the current limit.
func (e *Encoder) covered(s *encSlot) bool {
	return s.used && uint32(e.newest-s.seq) < uint32(e.cfg.Window) && s.n <= e.maxSym
}

// NextRepair appends one repair over the newest Window sources to dst and returns it (dst unchanged when no source
// is covered). It settles one owed repair, if any. dst with MaxRepair spare capacity never allocates.
func (e *Encoder) NextRepair(dst []byte) []byte {
	if e.due > 0 {
		e.due--
	}
	var h repairHeader
	have := false
	for i := range e.slots {
		s := &e.slots[i]
		if !e.covered(s) {
			continue
		}
		if !have || int32(s.seq-h.first) < 0 {
			h.first = s.seq
		}
		have = true
		h.symLen = max(h.symLen, s.n)
	}
	if !have {
		return dst
	}
	for i := range e.slots {
		if s := &e.slots[i]; e.covered(s) {
			h.mask |= 1 << (s.seq - h.first)
		}
	}
	h.id = e.id
	e.id++
	e.Repairs++
	start := len(dst)
	dst = slices.Grow(dst, RepairHeaderSize+h.symLen)
	dst = dst[:start+RepairHeaderSize+h.symLen]
	out := dst[start:]
	clear(out)
	putHeader(out, h)
	sym := out[RepairHeaderSize:]
	for i := range e.slots {
		if s := &e.slots[i]; e.covered(s) {
			mulAdd(sym, s.sym[:s.n], coef(h.first, h.id, s.seq))
		}
	}
	return dst
}

// Pending returns the protected sources added since the last burst became due.
func (e *Encoder) Pending() int { return e.since }

// ForceBurst makes n repairs (n is clamped to 1 … Repairs) due now for the sources pending, and returns the repairs owed: the
// caller's time bound, so a loss at a low packet rate is repaired within the inner sender's reordering window (Linux
// RACK: min RTT / 4) rather than after Step more sources. One repair usually suffices for the few sources pending; a
// full burst follows Step sources as usual. It does nothing when no source is pending or repairs are off.
func (e *Encoder) ForceBurst(n int) int {
	if e.since > 0 && e.cfg.Step > 0 {
		e.since = 0
		e.due += min(max(n, 1), e.cfg.Repairs)
	}
	return e.due
}

// Due returns the repairs owed.
func (e *Encoder) Due() int { return e.due }

// Reset forgets every source (a new session or key).
func (e *Encoder) Reset() {
	for i := range e.slots {
		e.slots[i].used = false
		clear(e.slots[i].sym[:])
	}
	e.have, e.since, e.due = false, 0, 0
}
