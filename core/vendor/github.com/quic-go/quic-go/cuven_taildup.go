package quic

import (
	"math"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 40, tail duplication (internal/ackhandler/cuven_taildup.go).

// SetTailDuplication turns tail duplication on for the connection: when its 1-RTT send loop runs out of data, the
// stream data still outstanding (not acknowledged, not declared lost) is sent once more, newest first, each byte
// at most once, within a budget that refills at rate (0..1) times the bytes sent, up to burst bytes (it starts
// full). rate ≤ 0 or burst ≤ 0 turns it off (the default). Safe to call from any goroutine.
func (c *Conn) SetTailDuplication(rate float64, burst int) {
	if rate <= 0 || burst <= 0 || math.IsNaN(rate) {
		c.cuvenTailRate.Store(0)
		c.cuvenTailBurst.Store(0)
		return
	}
	c.cuvenTailRate.Store(int64(math.Float64bits(min(rate, 1))))
	c.cuvenTailBurst.Store(int64(burst))
}

// cuvenDuplicateTail runs on the run loop when the send loop had nothing to send.
func (c *Conn) cuvenDuplicateTail(now monotime.Time) {
	burst := c.cuvenTailBurst.Load()
	if burst <= 0 {
		return
	}
	c.sentPacketHandler.DuplicateTail(now, math.Float64frombits(uint64(c.cuvenTailRate.Load())), protocol.ByteCount(burst))
}

// DuplicateStreamFrame queues a copy of f, a STREAM frame of an outstanding packet, as a retransmission. The copy
// is counted as an outstanding frame when it is sent, as a retransmission is, so the stream completes once every
// copy is acknowledged or lost. Data below the stream's duplication offset is not copied again.
func (s *sendStreamAckHandler) DuplicateStreamFrame(f *wire.StreamFrame) protocol.ByteCount {
	end := f.Offset + f.DataLen()
	s.mutex.Lock()
	if s.resetErr != nil || s.shutdownErr != nil || end <= s.cuvenDupOffset || (f.DataLen() == 0 && !f.Fin) {
		s.mutex.Unlock()
		return 0
	}
	start := max(f.Offset, s.cuvenDupOffset)
	cp := wire.GetStreamFrame()
	cp.StreamID, cp.Offset, cp.Fin, cp.DataLenPresent = f.StreamID, start, f.Fin, true
	cp.Data = append(cp.Data[:0], f.Data[start-f.Offset:]...)
	s.cuvenDupOffset = end
	wasEmpty := len(s.retransmissionQueue) == 0
	s.retransmissionQueue = queueRetransmissionFrame(s.retransmissionQueue, cp) // patch 48: by offset when that is on
	s.mutex.Unlock()
	if wasEmpty {
		s.sender.onHasStreamRetransmission(s.streamID, (*SendStream)(s))
	}
	return cp.DataLen()
}
