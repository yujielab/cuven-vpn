package cuventransport

import "sync/atomic"

// DESIGN19 R17 (anti-classification, packet sizes): real HTTP/3 to a large site sends its bulk data in packets of
// the path's full QUIC size (quic-go's and browsers' current max packet size, after PMTUD around the 1441–1452 B
// class), while a full tunnel packet (a 1280 B inner packet in WireGuard, a bucketed envelope and a DATAGRAM frame)
// lands at 1354–1390 B: a size class real H3 rarely shows in bulk. FullPadPolicy pads every ack-eliciting 1-RTT packet
// that is already within FullPadReach of the packet's current maximum up to that maximum, so full-size tunnel packets
// sit in the same class as real H3's, in each direction and on each path.
//
// It is a quic-go patch 11 PacketSizePolicy, so it only touches 1-RTT packets sent alone in a datagram: Initials keep
// their 1200 B floor and size, PMTUD probes and path probes keep upstream's size, and maxPacketSize is the packer's
// live value per path, so the target follows PMTUD up and down (and resets with a migration). ACK-only packets keep
// their natural size. Padding is a deterministic function of the size the observer would otherwise see, so it is a
// post-processing of whatever size policy runs underneath (the provable channel's guarantee is kept).

// FullPadReach is how far below the maximum a packet may be and still be padded to it. 200 B covers a 1280 B inner
// packet on a path whose maximum is between about 1390 and 1590 B, and leaves the 1232 B bucket and smaller alone
// at a 1452 B maximum.
const FullPadReach = 200

// fullPadFloor: below it a packet is never padded to full, whatever the maximum (before PMTUD the maximum is
// 1200–1252 B and real H3 fills it too, so only packets that are already large qualify).
const fullPadFloor = 1100

// FullPadPolicy pads near-full 1-RTT packets to the maximum and hands every other packet to Inner (nil: unchanged).
// Active, if set, is asked per packet; false leaves packets to Inner, so a mode change takes effect at once. It is
// safe for concurrent use.
type FullPadPolicy struct {
	Inner interface {
		PacketSize(size, max int, ackOnly bool) int
	}
	Active func() bool
	Reach  int // 0: FullPadReach

	padded  atomic.Uint64
	packets atomic.Uint64
}

// NewFullPadPolicy returns a policy over inner (nil: none), gated by active (nil: always).
func NewFullPadPolicy(inner interface {
	PacketSize(size, max int, ackOnly bool) int
}, active func() bool) *FullPadPolicy {
	return &FullPadPolicy{Inner: inner, Active: active}
}

// PacketSize implements quic.PacketSizePolicy.
func (p *FullPadPolicy) PacketSize(size, max int, ackOnly bool) int {
	if !ackOnly && size < max && (p.Active == nil || p.Active()) {
		reach := p.Reach
		if reach <= 0 {
			reach = FullPadReach
		}
		if size >= fullPadFloor && size >= max-reach {
			p.padded.Add(uint64(max - size))
			p.packets.Add(1)
			return max
		}
	}
	if p.Inner != nil {
		return p.Inner.PacketSize(size, max, ackOnly)
	}
	return size
}

// Overhead returns the bytes the policy added and the packets it padded to full.
func (p *FullPadPolicy) Overhead() (padded, packets uint64) { return p.padded.Load(), p.packets.Load() }
