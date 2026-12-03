// Package fec is DESIGN19 LOSSY-1's loss-repair codec (隧道丢包修复): a systematic sliding-window random linear
// code over GF(2^8), the approach of RFC 8681 (Sliding Window Random Linear Codes), written in-house.
//
// Systematic: source packets travel unchanged; repair packets are linear combinations of the last Window sources
// the encoder was given, with coefficients derived from the repair's header (so no coefficient vector is sent). A
// sliding window rather than Reed-Solomon blocks: there are no block boundaries, so a repair sent right after a loss
// covers it without waiting for a block to fill, and repairs for overlapping windows add up (a lost repair is
// replaced by the next one, which covers the same sources plus newer ones). The decoder does online Gaussian
// elimination over the sources still missing in its window.
//
// The package only codes. Sequence numbers come from the caller (the envelope's, per direction), and so do the
// schedule's clock, the bounded retransmission and the decision what to protect (wire's integration). Memory is
// fixed at construction and steady state allocates nothing. Inputs are hostile-safe: a malformed or inconsistent
// repair is refused or yields nothing, never a panic or an out-of-window write.
package fec

import (
	"encoding/binary"
	"errors"
)

const (
	// MaxWindow is the largest number of sources one repair covers.
	MaxWindow = 32
	// MaxRepair is a repair packet's largest size, header included, so it fits the carrier's 1452-byte datagram.
	MaxRepair = 1452
	// RepairHeaderSize is the repair header: first seq (u32), coverage mask (u32: bit i = first+i), repair id
	// (u8), reserved (u8, 0), symbol length (u16).
	RepairHeaderSize = 12
	// MaxSymbol is the largest coded symbol: a 2-byte length then the source packet, zero-padded.
	MaxSymbol = MaxRepair - RepairHeaderSize
	// MaxProtected is the largest source packet a repair can carry. Larger sources are not protected. The
	// goodput cost of the cap: a 1452-byte datagram budget leaves 1438 bytes of source per protected packet (14
	// bytes, 1 %, below what an unprotected source could carry), on top of the repair overhead Repairs/Step.
	MaxProtected = MaxSymbol - 2
)

// Config is a code's shape; encoder and decoder of one direction use the same.
type Config struct {
	// Window is the number of newest sources each repair covers (1–MaxWindow).
	Window int
	// Step: a burst of repairs is due after every Step sources (1–Window).
	Step int
	// Repairs is the burst's size (≥ 1). Every source is covered by about Repairs·Window/Step repairs; LOSSY-1
	// asks for at least 2.
	Repairs int
}

var errConfig = errors.New("fec: invalid config (1 ≤ Step ≤ Window ≤ 32, Repairs ≥ 1, Repairs·Window/Step ≥ 2)")

func (c Config) valid() error {
	if c.Window < 1 || c.Window > MaxWindow || c.Step < 1 || c.Step > c.Window || c.Repairs < 1 || c.Repairs > 16 ||
		c.Repairs*c.Window < 2*c.Step {
		return errConfig
	}
	return nil
}

// Overhead returns the repair bytes per source byte the schedule sends at full-size packets: Repairs/Step.
func (c Config) Overhead() float64 { return float64(c.Repairs) / float64(c.Step) }

// repairHeader is a parsed repair header.
type repairHeader struct {
	first  uint32
	mask   uint32
	id     byte
	symLen int
}

func putHeader(b []byte, h repairHeader) {
	binary.BigEndian.PutUint32(b[0:], h.first)
	binary.BigEndian.PutUint32(b[4:], h.mask)
	b[8], b[9] = h.id, 0
	binary.BigEndian.PutUint16(b[10:], uint16(h.symLen))
}

var errRepair = errors.New("fec: malformed repair")

func parseHeader(b []byte) (repairHeader, []byte, error) {
	if len(b) < RepairHeaderSize+2 || len(b) > MaxRepair {
		return repairHeader{}, nil, errRepair
	}
	h := repairHeader{
		first:  binary.BigEndian.Uint32(b[0:]),
		mask:   binary.BigEndian.Uint32(b[4:]),
		id:     b[8],
		symLen: int(binary.BigEndian.Uint16(b[10:])),
	}
	// The mask's first bit is the first seq (a canonical header); the symbol is exactly symLen bytes.
	if h.mask&1 == 0 || b[9] != 0 || h.symLen < 2 || h.symLen > MaxSymbol || len(b) != RepairHeaderSize+h.symLen {
		return repairHeader{}, nil, errRepair
	}
	return h, b[RepairHeaderSize:], nil
}

// coef returns the nonzero coefficient of source seq in the repair (first, id): a fixed mix of the three, so the
// coefficients of different repairs over the same sources differ (independent with high probability).
func coef(first uint32, id byte, seq uint32) byte {
	x := uint64(first)<<32 | uint64(seq)
	x ^= uint64(id) * 0x9e3779b97f4a7c15
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return byte(x%255) + 1
}
