package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: patch 26. HyStart++ (RFC 9406) for the NewReno sender's slow start, in place of hybrid slow start's
// permanent exit. An RTT rise ends slow start only after Conservative Slow Start (CSS) confirms it: during CSS the
// window grows a quarter as fast, and a round whose minimum RTT falls back below the CSS baseline returns to slow
// start, so one delay step or jitter at connect (≥ minRTT/8, common on Wi-Fi and cellular) no longer ends slow start
// at a small window for good. Loss still ends slow start at once (OnCongestionEvent).
const (
	hsppMinRTTThresh  = 4 * time.Millisecond
	hsppMaxRTTThresh  = 16 * time.Millisecond
	hsppMinRTTDivisor = 8
	hsppNRTTSample    = 8
	hsppCSSGrowthDiv  = 4
	hsppCSSRounds     = 5
	hsppLowWindowPkts = 16 // as hybrid slow start: no CSS below 16 packets
)

type hystartPP struct {
	lastSent  protocol.PacketNumber
	roundEnd  protocol.PacketNumber
	started   bool
	lastMin   time.Duration // the previous round's minimum RTT (0: none yet)
	curMin    time.Duration
	samples   int
	inCSS     bool
	cssBase   time.Duration
	cssRounds int
}

func (h *hystartPP) OnPacketSent(pn protocol.PacketNumber) { h.lastSent = pn }

// OnRTTSample takes one RTT sample in slow start (CSS included).
func (h *hystartPP) OnRTTSample(rtt time.Duration, cwndPackets protocol.ByteCount) {
	if !h.started {
		h.started, h.roundEnd = true, h.lastSent
	}
	if h.curMin == 0 || rtt < h.curMin {
		h.curMin = rtt
	}
	h.samples++
	if h.samples < hsppNRTTSample || h.lastMin == 0 {
		return
	}
	if h.inCSS {
		if h.curMin < h.cssBase { // the rise was spurious: back to slow start
			h.inCSS, h.cssRounds = false, 0
		}
		return
	}
	thresh := min(max(h.lastMin/hsppMinRTTDivisor, hsppMinRTTThresh), hsppMaxRTTThresh)
	if cwndPackets >= hsppLowWindowPkts && h.curMin >= h.lastMin+thresh {
		h.inCSS, h.cssBase, h.cssRounds = true, h.curMin, 0
	}
}

// OnPacketAcked ends a round when its last packet is acknowledged. It reports true when CSS has lasted
// hsppCSSRounds rounds: slow start ends.
func (h *hystartPP) OnPacketAcked(pn protocol.PacketNumber) bool {
	if !h.started || pn <= h.roundEnd {
		return false
	}
	if h.samples >= hsppNRTTSample || h.lastMin == 0 {
		h.lastMin = h.curMin
	}
	h.started, h.curMin, h.samples = false, 0, 0
	if h.inCSS {
		h.cssRounds++
		if h.cssRounds >= hsppCSSRounds {
			h.inCSS = false
			return true
		}
	}
	return false
}

// growth is the slow-start increase per acknowledged packet.
func (h *hystartPP) growth(maxDatagramSize protocol.ByteCount) protocol.ByteCount {
	if h.inCSS {
		return maxDatagramSize / hsppCSSGrowthDiv
	}
	return maxDatagramSize
}

// reset leaves CSS (after a loss or a timeout).
func (h *hystartPP) reset() { *h = hystartPP{lastSent: h.lastSent} }
