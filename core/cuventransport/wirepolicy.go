package cuventransport

import (
	"slices"
	"sync/atomic"
)

// DESIGN14 P5a (X6), stage 1: shape the unit the observer sees on QUIC. Several envelopes can share one 1-RTT
// packet, so padding each envelope to a bucket leaves the packet size free between buckets. A WirePolicy (quic-go
// patch 11's PacketSizePolicy) pads the packet itself up to the next wire target, so every ack-eliciting 1-RTT
// packet the client sends alone in a datagram has a size from the target set. Stage 1 keeps the envelope padding
// underneath (DESIGN12 U1's floor), so it can only add uncertainty; stage 2 (dropping envelope padding where the leak
// metric proves no loss) is not built.
//
// Experimental (client flag 「wire-shaping」, off by default). Downstream shaping needs the relay to pad its packets
// (NEG bit wsh), which a WirePolicy on the relay's quic.Config does once a relay offers it.

// WireOverhead is what a 1-RTT packet carrying one envelope in a DATAGRAM frame adds to the envelope: a short header
// with an 8-byte connection ID and up to a 4-byte packet number, the frame's type and length, the quarter stream ID
// and the AEAD tag.
const WireOverhead = 1 + 8 + 4 + 1 + 2 + 1 + 16

// wireTargets are the packet sizes a WirePolicy pads to: each envelope bucket plus WireOverhead, so a packet with one
// bucketed envelope lands exactly on a target, and packets that coalesce envelopes or carry stream data round up to
// the next one.
var wireTargets = func() []int {
	out := make([]int, 0, len(wireBuckets))
	for _, b := range wireBuckets {
		out = append(out, b+WireOverhead)
	}
	return out
}()

// WirePolicy pads 1-RTT packets to wire targets. ACK-only packets keep their natural size (as browsers' ACKs, about
// 40–60 bytes; padding them would also bypass congestion control). It is safe for concurrent use.
type WirePolicy struct {
	targets []int
	padded  atomic.Uint64 // bytes of PADDING added
	packets atomic.Uint64 // packets shaped
}

// NewWirePolicy returns a policy over the default targets.
func NewWirePolicy() *WirePolicy { return &WirePolicy{targets: wireTargets} }

// PacketSize implements quic.PacketSizePolicy: the smallest target that holds size, or max when none fits below it.
func (p *WirePolicy) PacketSize(size, max int, ackOnly bool) int {
	if ackOnly || size >= max {
		return size
	}
	target := max
	if i, _ := slices.BinarySearch(p.targets, size); i < len(p.targets) && p.targets[i] <= max {
		target = p.targets[i]
	}
	p.padded.Add(uint64(target - size))
	p.packets.Add(1)
	return target
}

// Overhead returns the bytes the policy added and the packets it shaped.
func (p *WirePolicy) Overhead() (padded, packets uint64) { return p.padded.Load(), p.packets.Load() }

// WireTargets returns the packet sizes a WirePolicy pads to.
func WireTargets() []int { return slices.Clone(wireTargets) }
