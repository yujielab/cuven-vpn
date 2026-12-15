package ackhandler

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 40, tail duplication. When the 1-RTT send loop runs out of data, the stream data of the packets still
// outstanding (not acknowledged, not declared lost) is sent once more, newest first, back to the first packet an
// earlier call looked at. A loss in a flow's last flight (a short
// flow is all last flight) is then repaired by the copy, about one transmission time later, instead of by loss
// detection a round trip or a PTO later. Each byte of a stream is duplicated at most once (the stream keeps the
// offset below which it has duplicated: the copies and later retransmissions are never copied again). The copies
// are ordinary packets: counted in bytes in flight, paced and windowed by the congestion controller. A token
// budget bounds them: it refills at rate times the bytes sent, up to burst, and starts full, so a connection that
// runs out of data all the time (a paced stream) pays at most rate of its bytes.

// StreamFrameDuplicator is a stream's frame handler that can queue a copy of one of its outstanding frames. It
// reports the stream bytes it queued (0 when the stream is reset or the range was duplicated before).
type StreamFrameDuplicator interface {
	DuplicateStreamFrame(f *wire.StreamFrame) protocol.ByteCount
}

type tailDupState struct {
	tokens   float64
	lastSent protocol.ByteCount
	started  bool
	picked   []*packet // DuplicateTail's scratch
	// ranges are the byte ranges sent twice whose fate is still open, oldest first (tailRanges at most).
	ranges []tailRange
}

// A copied range and what became of its two packets (R21 tail repair). The original and its copy carry the same
// bytes, so the peer needs only one of them:
//
//   - Once a packet that covers the range is acknowledged, a later loss of the other one needs no repair: its
//     stream frame is handed to the stream as acknowledged (no third copy), and an installed controller hears of
//     the packet as a NoCongestion loss (bytes out of flight, nothing for its loss model).
//   - When one of the two is declared lost first, it is a loss like any other (the stream queues the data again,
//     the controller counts it). If the other one is acknowledged afterwards, the copy did repair it, and the
//     controller is told that the loss was spurious (OnSpuriousLoss, which the loss-tolerant senders refund).
//     Only a packet sent before the loss was declared can be the other one: a later packet with these bytes is
//     the retransmission, and then the loss stands.
//
// So a copy never adds a loss event to the controller's model that the copy itself made harmless; a range both of
// whose packets are lost counts twice, as two lost packets do.
type tailRange struct {
	sid        protocol.StreamID
	start, end protocol.ByteCount
	acked      bool
	lost       protocol.PacketNumber // the packet of the pair declared lost while the range was open
	lostMark   protocol.PacketNumber // the largest packet number sent when it was declared lost
	hasLost    bool
}

// tailRanges bounds the open ranges: the oldest is forgotten (its packets are then ordinary packets).
const tailRanges = 64

func (t *tailDupState) note(sid protocol.StreamID, start, end protocol.ByteCount) {
	if len(t.ranges) >= tailRanges {
		t.ranges = append(t.ranges[:0], t.ranges[1:]...)
	}
	t.ranges = append(t.ranges, tailRange{sid: sid, start: start, end: end})
}

// within returns the open range that holds all of f, or -1.
func (t *tailDupState) within(f *wire.StreamFrame) int {
	if f.DataLen() == 0 {
		return -1
	}
	end := f.Offset + f.DataLen()
	for i := range t.ranges {
		if r := &t.ranges[i]; r.sid == f.StreamID && f.Offset >= r.start && end <= r.end {
			return i
		}
	}
	return -1
}

func (t *tailDupState) drop(i int) { t.ranges = append(t.ranges[:i], t.ranges[i+1:]...) }

// tailAcked notes an acknowledged stream frame: every open range it covers is delivered. It returns through
// refund the packets of those ranges that were declared lost before (the controller is told they were spurious).
func (h *sentPacketHandler) tailAcked(pn protocol.PacketNumber, f *wire.StreamFrame, refund []protocol.PacketNumber) []protocol.PacketNumber {
	t := &h.tailDup
	end := f.Offset + f.DataLen()
	for i := 0; i < len(t.ranges); i++ {
		r := &t.ranges[i]
		if r.sid != f.StreamID || f.Offset > r.start || end < r.end {
			continue
		}
		if r.acked { // the second acknowledgement of these bytes: nothing is left to decide
			t.drop(i)
			i--
			continue
		}
		if r.hasLost && pn <= r.lostMark {
			refund = append(refund, r.lost)
		}
		// Delivered. The range stays until one more packet with these bytes is acknowledged or lost (the other
		// one of the pair, or the retransmission a loss already queued): that one needs no repair either.
		r.acked, r.hasLost = true, false
	}
	return refund
}

// tailRepaired reports whether f's bytes were delivered by the other packet of a copied pair.
func (h *sentPacketHandler) tailRepaired(f *wire.StreamFrame) bool {
	i := h.tailDup.within(f)
	return i >= 0 && h.tailDup.ranges[i].acked
}

// tailLost is called for a 1-RTT packet about to be declared lost, before its frames are queued again. It reports
// whether the loss needs no repair: every stream frame in it lies in a range already delivered. Otherwise, a
// packet whose only undelivered stream data is one open range is remembered there, for a refund if the other
// packet of the pair is acknowledged later.
func (h *sentPacketHandler) tailLost(p *packet, pn protocol.PacketNumber) (repaired bool) {
	t := &h.tailDup
	if len(t.ranges) == 0 || len(p.StreamFrames) == 0 {
		return false
	}
	open, at := 0, -1
	for _, f := range p.StreamFrames {
		i := t.within(f.Frame)
		if i < 0 {
			return false
		}
		if !t.ranges[i].acked {
			open++
			at = i
		}
	}
	switch {
	case open == 0:
		for _, f := range p.StreamFrames { // both packets of each range are accounted for
			if i := t.within(f.Frame); i >= 0 {
				t.drop(i)
			}
		}
		// The ranges are gone before queueFramesForRetransmission looks: hand the frames over here.
		for _, f := range p.StreamFrames {
			if f.Handler != nil {
				f.Handler.OnAcked(f.Frame)
			}
		}
		p.StreamFrames = nil
		return true
	case open == 1:
		if r := &t.ranges[at]; r.hasLost { // both lost: two losses, the range is closed
			t.drop(at)
		} else {
			r.lost, r.lostMark, r.hasLost = pn, h.appDataPackets.largestSent, true
		}
	}
	return false
}

func (h *sentPacketHandler) DuplicateTail(_ monotime.Time, rate float64, burst protocol.ByteCount) protocol.ByteCount {
	if rate <= 0 || burst <= 0 {
		return 0
	}
	t := &h.tailDup
	if !t.started {
		t.started, t.tokens, t.lastSent = true, float64(burst), h.bytesSent
	}
	t.tokens = min(t.tokens+rate*float64(h.bytesSent-t.lastSent), float64(burst))
	t.lastSent = h.bytesSent
	if t.tokens < float64(protocol.MinInitialPacketSize) {
		return 0
	}
	// Pick newest first within the budget, then queue oldest first: a stream copies each range once, below an
	// offset that only grows, so its frames must come in offset order.
	hist := &h.hist
	picked := t.picked[:0]
	budget := t.tokens
	for i := len(hist.packets) - 1; i >= 0; i-- {
		p := hist.packets[i]
		if p == nil {
			continue
		}
		if p.cuvenTailSeen {
			break // looked at by an earlier call: so is everything older, or the budget stopped it then
		}
		if p.EncryptionLevel != protocol.Encryption1RTT || len(p.StreamFrames) == 0 ||
			p.IsPathMTUProbePacket || p.isPathProbePacket || p.isBypass {
			continue
		}
		var size protocol.ByteCount
		for _, f := range p.StreamFrames {
			size += f.Frame.DataLen()
		}
		if float64(size) > budget {
			break
		}
		budget -= float64(size)
		p.cuvenTailSeen = true
		picked = append(picked, p)
	}
	var queued protocol.ByteCount
	for i := len(picked) - 1; i >= 0; i-- {
		for _, f := range picked[i].StreamFrames {
			if d, ok := f.Handler.(StreamFrameDuplicator); ok {
				n := d.DuplicateStreamFrame(f.Frame)
				queued += n
				t.tokens -= float64(n)
				if n > 0 { // the stream copied the frame's last n bytes
					end := f.Frame.Offset + f.Frame.DataLen()
					t.note(f.Frame.StreamID, end-n, end)
				}
			}
		}
		picked[i] = nil
	}
	t.picked = picked[:0]
	return queued
}
