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

// WireOverhead is what a 1-RTT packet carrying one envelope in a DATAGRAM frame adds to the envelope, as the HTTP/3
// carrier frames it: a short header with quic-go's 4-byte connection ID and a packet number of up to 4 bytes (quic-go
// usually sends 2), the frame's type and 2-byte length, the quarter stream ID, the CONNECT-UDP context ID and the
// AEAD tag: 30 bytes at most with a 4-byte destination connection ID (upstream: the relay's, quic-go's default), so
// such a packet with one bucketed envelope never overshoots its target. Downstream the destination is the client's
// ID, 8 bytes with a persona: a relay that pads would need targets 4 bytes larger. Measured, quic-go
// sends such a packet with a 2-byte packet number and no length on its last frame, 26 bytes: it gets 4 bytes of
// padding.
const WireOverhead = 1 + 4 + 4 + 1 + 2 + 1 + 1 + 16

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
