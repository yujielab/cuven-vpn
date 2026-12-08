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
			}
		}
		picked[i] = nil
	}
	t.picked = picked[:0]
	return queued
}
