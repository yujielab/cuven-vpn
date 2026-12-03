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
	// repairs made, Stale seqs that did not advance (ignored).
	Added, Skipped, Repairs, Stale uint64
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

// ForceBurst makes a burst due now for the sources pending, and returns the repairs owed: the caller's time bound,
// so a loss at a low packet rate is repaired within the inner sender's reordering window (Linux RACK: min RTT / 4)
// rather than after Step more sources. It does nothing when no source is pending.
func (e *Encoder) ForceBurst() int {
	if e.since > 0 {
		e.since = 0
		e.due += e.cfg.Repairs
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
