package bbr

import (
	"time"

	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: LOSSY-5. Careful resume for BBRv1, the same phases as NewReno's patch 12 (draft-ietf-tsvwg-careful-resume):
// reconnaissance waits for an RTT sample; if the smoothed RTT is within a factor of two of the remembered one and
// the sender is still in STARTUP without a loss, the window jumps to half the remembered window and the pacing rate
// to that half window per smoothed RTT (never below what STARTUP already paces). The unvalidated flight is a jumped
// window's worth of data sent after the jump; a loss in it retreats to max(min(PipeSize, jump)/2, the minimum
// window), paced at that window per RTT; an ACK beyond it validates and BBR's own model carries on.

const (
	bbrCROff uint8 = iota
	bbrCRReconnaissance
	bbrCRUnvalidated
)

type bbrResume struct {
	phase  uint8
	cwnd   protocol.ByteCount
	rtt    time.Duration
	jumpPN protocol.PacketNumber
	endPN  protocol.PacketNumber
	sent   protocol.ByteCount
	pipe   protocol.ByteCount
}

var _ congestion.CarefulResumer = &bbrSender{}

// SetCarefulResume arms careful resume with a previous connection's (or path's) window and smoothed RTT. Refused
// once STARTUP is over, and when it would not raise the window.
func (b *bbrSender) SetCarefulResume(cwnd protocol.ByteCount, rtt time.Duration) {
	cwnd = min(cwnd, b.maxCongestionWindow)
	if rtt <= 0 || cwnd/2 <= b.congestionWindow || b.mode != bbrModeStartup || b.isAtFullBandwidth {
		return
	}
	b.cr = bbrResume{phase: bbrCRReconnaissance, cwnd: cwnd, rtt: rtt, endPN: invalidPacketNumber}
}

// CarefulResumeAcked counts what was delivered of packets sent after the jump (PipeSize).
func (b *bbrSender) CarefulResumeAcked(number protocol.PacketNumber, bytes protocol.ByteCount) {
	if b.cr.phase == bbrCRUnvalidated && number > b.cr.jumpPN {
		b.cr.pipe += bytes
	}
}

func (b *bbrSender) carefulResumeSent(pn protocol.PacketNumber, bytes protocol.ByteCount) {
	if b.cr.phase != bbrCRUnvalidated || b.cr.endPN != invalidPacketNumber || pn <= b.cr.jumpPN {
		return
	}
	b.cr.sent += bytes
	if b.cr.sent >= b.cr.cwnd/2 {
		b.cr.endPN = pn
	}
}

func (b *bbrSender) carefulResumeEvent(acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo) {
	switch b.cr.phase {
	case bbrCRReconnaissance:
		if len(lost) != 0 || b.mode != bbrModeStartup || b.isAtFullBandwidth {
			b.cr.phase = bbrCROff
			return
		}
		srtt := b.rttStats.SmoothedRTT()
		if srtt <= 0 || len(acked) == 0 {
			return
		}
		if srtt*2 < b.cr.rtt || srtt > 2*b.cr.rtt {
			b.cr.phase = bbrCROff
			return
		}
		jump := b.cr.cwnd / 2
		if jump <= b.congestionWindow {
			b.cr.phase = bbrCROff
			return
		}
		b.congestionWindow = min(jump, b.maxCongestionWindow)
		b.pacingRate = max(b.pacingRate, BandwidthFromDelta(jump, srtt))
		b.cr.jumpPN, b.cr.endPN = b.lastSentPacket, invalidPacketNumber
		b.cr.sent, b.cr.pipe = 0, b.bytesInFlight
		b.cr.phase = bbrCRUnvalidated
	case bbrCRUnvalidated:
		for _, p := range lost {
			if b.cr.endPN == invalidPacketNumber || p.PacketNumber <= b.cr.endPN {
				b.cr.phase = bbrCROff
				w := max(min(b.cr.pipe, b.cr.cwnd/2)/2, b.minCongestionWindow)
				b.congestionWindow = w
				if srtt := b.rttStats.SmoothedRTT(); srtt > 0 {
					b.pacingRate = BandwidthFromDelta(w, srtt)
				}
				return
			}
		}
		if n := len(acked); n != 0 && b.cr.endPN != invalidPacketNumber && acked[n-1].PacketNumber > b.cr.endPN {
			b.cr.phase = bbrCROff // validated
		}
	}
}
