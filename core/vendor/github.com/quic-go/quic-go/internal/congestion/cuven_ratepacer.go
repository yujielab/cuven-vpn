package congestion

import (
	"math"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: patch 19. RatePacer is quic-go's token-bucket pacer at a rate given per call in bytes per second, for a
// Controller that does not pace itself.
type RatePacer struct{ p *pacer }

func NewRatePacer(maxDatagramSize protocol.ByteCount) *RatePacer {
	return &RatePacer{p: newPacer(maxDatagramSize)}
}

// rateOf converts a rate in bytes per second, clamped to [1, the largest the bandwidth type holds] (the ack
// handler's guard already refuses rates below one packet per second).
func rateOf(bytesPerSec float64) bandwidth {
	const maxBytes = float64(math.MaxUint64 / uint64(bytesPerSecond) / 2)
	return bandwidth(min(max(bytesPerSec, 1), maxBytes)) * bytesPerSecond
}

func (r *RatePacer) SentPacket(t monotime.Time, size protocol.ByteCount, rate float64) {
	r.p.SentPacket(t, size, rateOf(rate))
}

func (r *RatePacer) Budget(now monotime.Time, rate float64) protocol.ByteCount {
	return r.p.Budget(now, rateOf(rate))
}

func (r *RatePacer) TimeUntilSend(rate float64) monotime.Time { return r.p.TimeUntilSend(rateOf(rate)) }

func (r *RatePacer) SetMaxDatagramSize(s protocol.ByteCount) { r.p.SetMaxDatagramSize(s) }
