package fec

import (
	"encoding/binary"
	"slices"
)

// Encoder makes the repairs of one direction. Not safe for concurrent use.
type Encoder struct {
	cfg Config
	// slots hold the last Window sources by seq % MaxWindow, each as its symbol (2-byte length, then the packet).
	slots [MaxWindow]encSlot
	// newest is the last source's seq; have is false until the first.
	newest uint32
	have   bool
	// since counts sources since the last burst; due counts repairs owed.
	since, due int
	id         byte
	// Skipped counts sources too large to protect; Stale counts sources whose seq did not advance.
	Skipped, Stale uint64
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
	return &Encoder{cfg: cfg}, nil
}

// Add takes a source packet the caller sent as seq (seqs increase, wrapping, and may skip: a seq never sent, such
// as one the caller's queue dropped, is simply never added) and returns the repairs now owed: call NextRepair that
// many times. A packet over MaxProtected is not protected (counted in Skipped).
func (e *Encoder) Add(seq uint32, pkt []byte) int {
	if e.have && int32(seq-e.newest) <= 0 {
		e.Stale++
		return e.due
	}
	e.have, e.newest = true, seq
	s := &e.slots[seq%MaxWindow]
	if len(pkt) > MaxProtected {
		s.used = false
		e.Skipped++
	} else {
		s.used, s.seq, s.n = true, seq, 2+len(pkt)
		binary.BigEndian.PutUint16(s.sym[:], uint16(len(pkt)))
		copy(s.sym[2:], pkt)
	}
	if e.since++; e.since >= e.cfg.Step {
		e.since = 0
		e.due += e.cfg.Repairs
	}
	return e.due
}

// covered reports whether slot s holds one of the newest Window sources.
func (e *Encoder) covered(s *encSlot) bool {
	return s.used && uint32(e.newest-s.seq) < uint32(e.cfg.Window)
}

// NextRepair appends one repair over the newest Window sources to dst and returns it (dst unchanged when no source
// is covered). It settles one owed repair, if any.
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
	start := len(dst)
	dst = slices.Grow(dst, RepairHeaderSize+h.symLen) // no allocation when dst has the capacity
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

// Pending returns the sources added since the last burst became due.
func (e *Encoder) Pending() int { return e.since }

// ForceBurst makes a burst due now for the sources pending, and returns the repairs owed: the caller's time bound,
// so a loss at a low packet rate is repaired within the inner sender's reordering window rather than after Step
// more sources. It does nothing when no source is pending.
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
