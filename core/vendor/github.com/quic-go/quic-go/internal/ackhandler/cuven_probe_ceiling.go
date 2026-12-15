package ackhandler

import (
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: patch 37, the probe ceiling (Config.ProbeCeiling).
//
// quic-go doubles the probe timeout on every PTO without an acknowledgement, up to 60 s: after a 10 s outage the
// next probe of the 1-RTT space is seconds away, and until it is acknowledged a sender whose window is full of lost
// packets sends nothing. With a ceiling the interval between application-data probes stops growing at the ceiling
// (never below the path's own unscaled PTO) for a window that starts at the run's first PTO, and only while the
// application says it has demand; after the window, or without demand, the interval doubles again from where it
// stood. A probe at the ceiling is one packet, not two. The Initial and Handshake spaces keep upstream's backoff:
// a handshake is never retransmitted faster.
//
// The second half is the path's return: the first 1-RTT packet that arrives while PTOs are running, without
// acknowledging anything new, sends one probe at once (at most one per PTO, so a peer that is heard but does not
// hear costs at most one more packet per interval). Its acknowledgement, not the packet, resets the PTO count, as
// in RFC 9002.
type cuvenProbeCeiling struct {
	ceiling, window time.Duration
	demand          *atomic.Bool
	exp             uint32        // the application-data backoff exponent in effect
	last            uint32        // ptoCount at the last application-data PTO
	since           monotime.Time // the first PTO of this run
	heard           bool          // a packet arrived since the last PTO and its probe was queued
	// Cuven: patch 45. jitter spreads each capped interval uniformly over ceiling ± jitter; cur is the one in
	// effect (the ceiling itself without jitter).
	jitter, cur time.Duration
	// Cuven: patch 46. split sends one probe per PTO and doubles every second PTO (cuven_probe_split.go).
	split bool
	// Cuven: patch 58. onHeard is the path's-return half alone (cuven_probe_heard.go): upstream's timer, untouched.
	onHeard *atomic.Bool
	// queued: a reactive probe (a packet heard, ProbeNow) is queued and not sent yet (patch 58).
	queued bool
}

func (h *sentPacketHandler) SetProbeCeiling(ceiling, window time.Duration, demand *atomic.Bool) {
	h.cuvenProbe = cuvenProbeCeiling{ceiling: ceiling, window: window, demand: demand, cur: ceiling}
}

// cuvenCapped reports whether the ceiling holds now.
func (h *sentPacketHandler) cuvenCapped(now monotime.Time) bool {
	c := &h.cuvenProbe
	return h.ptoCount > 0 && now.Sub(c.since) < c.window && (c.demand == nil || c.demand.Load())
}

// cuvenScaledPTO is getScaledPTO(true) for the application-data space.
func (h *sentPacketHandler) cuvenScaledPTO(now monotime.Time) time.Duration {
	c := &h.cuvenProbe
	if c.ceiling <= 0 && c.split && h.ptoCount > 0 { // patch 46
		if e := cuvenSplitExp(h.ptoCount); e < 16 {
			if d := h.rttStats.PTO(true) << e; d > 0 && d < maxPTODuration {
				return d
			}
		}
		return maxPTODuration
	}
	if c.ceiling <= 0 {
		return h.getScaledPTO(true)
	}
	base := h.rttStats.PTO(true)
	if h.ptoCount == 0 {
		return base
	}
	pto := maxPTODuration
	if c.exp < 16 {
		if d := base << c.exp; d > 0 && d < maxPTODuration {
			pto = d
		}
	}
	if h.cuvenCapped(now) {
		// Patch 45: once the doubling reaches the jitter range's floor the drawn interval is used as it is, above
		// the doubled value too (a min with it would hold every higher draw at one exact interval); below the
		// floor the doubling goes on. Without a jitter this is patch 37's min(pto, max(ceiling, base)).
		if cur := max(c.cur, base); pto >= max(c.ceiling-c.jitter, base) || pto > cur {
			pto = cur
		}
	}
	return pto
}

// cuvenOnPTO follows an application-data PTO (ptoCount already counts it) and reports whether the next interval is
// held at the ceiling.
func (h *sentPacketHandler) cuvenOnPTO(now monotime.Time) bool {
	c := &h.cuvenProbe
	if c.ceiling <= 0 {
		c.heard = false
		return c.split // patch 46: one probe per PTO
	}
	if h.ptoCount == 1 || h.ptoCount != c.last+1 {
		c.exp, c.since = h.ptoCount-1, now // a new run of PTOs (upstream's exponent so far)
	}
	c.last, c.heard = h.ptoCount, false
	c.cur = cuvenDraw(c.ceiling, c.jitter, h.rttStats.PTO(true)) // patch 45
	if base := h.rttStats.PTO(true); h.cuvenCapped(now) && (c.exp >= 16 || base<<c.exp >= max(c.ceiling, base)) {
		return true
	}
	c.exp++
	return false
}

// cuvenHeardPacket is called for every received packet, after its frames were handled: an acknowledgement of
// anything new has reset ptoCount by now.
func (h *sentPacketHandler) cuvenHeardPacket(l protocol.EncryptionLevel) {
	c := &h.cuvenProbe
	if c.ceiling <= 0 && !c.split && !c.reactive() || c.heard || l != protocol.Encryption1RTT || h.ptoCount == 0 || !h.handshakeConfirmed ||
		h.appDataPackets.numOutstanding == 0 {
		return
	}
	c.heard = true
	if h.numProbesToSend == 0 {
		h.numProbesToSend = 1
		c.queued = true // patch 58: SentPacket leaves the PTO alarm alone for it
	}
	h.ptoMode = SendPTOAppData
}
