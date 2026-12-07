package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

const (
	// maxDatagramSize is the default maximum packet size used in the Linux TCP implementation.
	// Used in QUIC for congestion window computations in bytes.
	initialMaxDatagramSize     = protocol.ByteCount(protocol.InitialPacketSize)
	maxBurstPackets            = 3
	renoBeta                   = 0.7 // Reno backoff factor.
	minCongestionWindowPackets = 2
	initialCongestionWindow    = 32
)

// renoUndoState saves Reno's state before the latest cutback.
type renoUndoState struct {
	congestionWindow   protocol.ByteCount
	slowStartThreshold protocol.ByteCount
	numAckedPackets    uint64
	// Previous cutback's boundary; renoSender holds the current boundary.
	largestSentAtLastCutback protocol.PacketNumber
	// Includes ECN events, which cannot be undone by spurious-loss reports.
	numCongestionEvents uint64
}

func (s *renoUndoState) IsActive() bool {
	return s.numCongestionEvents > 0
}

func (s *renoUndoState) Reset() {
	*s = renoUndoState{}
}

type renoSender struct {
	hystart  hystartPP // Cuven: patch 26 (HyStart++, in place of hybridSlowStart)
	rttStats *utils.RTTStats
	pacer    *pacer

	// Track the largest packet that has been sent.
	largestSentPacketNumber protocol.PacketNumber

	// Track the largest packet that has been acked.
	largestAckedPacketNumber protocol.PacketNumber

	// Largest packet number sent when the latest CWND cutback occurred.
	largestSentAtLastCutback protocol.PacketNumber

	// Congestion window in bytes.
	congestionWindow protocol.ByteCount

	// Slow start congestion window in bytes, aka ssthresh.
	slowStartThreshold protocol.ByteCount

	// ACK counter for the Reno implementation.
	numAckedPackets uint64

	// Retained after recovery, since spurious losses can be reported later.
	undoState renoUndoState

	maxDatagramSize protocol.ByteCount

	lastState qlog.CongestionState
	qlogger   qlogwriter.Recorder

	// Cuven: patch 12, careful resume (draft-ietf-tsvwg-careful-resume).
	cr carefulResume
}

var _ SendAlgorithm = &renoSender{}

// Cuven: CarefulResumer is a sender that can start from the congestion
// window and RTT a previous connection on the same path measured (patch 12).
type CarefulResumer interface {
	SetCarefulResume(cwnd protocol.ByteCount, rtt time.Duration)
	// CarefulResumeAcked reports the size of each acknowledged packet that
	// counts in the bytes in flight, before OnPacketAcked: what was
	// delivered after the jump is the retreat's PipeSize.
	CarefulResumeAcked(number protocol.PacketNumber, bytes protocol.ByteCount)
}

// Cuven: carefulResume is patch 12's state. Phases: off; reconnaissance
// (waiting for the first RTT sample after the handshake is confirmed);
// unvalidated (jumped: a loss in the unvalidated flight retreats, an ACK
// beyond it validates).
type carefulResume struct {
	phase  uint8
	cwnd   protocol.ByteCount // the previous connection's window
	rtt    time.Duration      // the previous connection's smoothed RTT
	jumpPN protocol.PacketNumber
	// The unvalidated flight is the packets after jumpPN up to endPN, the
	// one that completes a jumped window's worth of data (sent counts it).
	endPN protocol.PacketNumber
	sent  protocol.ByteCount
	pipe  protocol.ByteCount // PipeSize: the flight at the jump plus bytes acknowledged of packets sent after it
}

const (
	crOff uint8 = iota
	crReconnaissance
	crUnvalidated
)

var _ CarefulResumer = &renoSender{}

// SetCarefulResume arms careful resume with a previous connection's window
// and RTT. Values that would not raise the window are ignored. Armed late
// (Conn.ArmCarefulResume, LOSSY-5: the relay learns who the client is only
// after authorization), it is refused once the sender left slow start or cut
// back: congestion on this path already spoke.
func (c *renoSender) SetCarefulResume(cwnd protocol.ByteCount, rtt time.Duration) {
	cwnd = min(cwnd, c.maxCongestionWindow())
	if rtt <= 0 || cwnd/2 <= c.congestionWindow {
		return
	}
	if c.largestSentAtLastCutback != protocol.InvalidPacketNumber || !c.inSlowStart() {
		return
	}
	c.cr = carefulResume{phase: crReconnaissance, cwnd: cwnd, rtt: rtt}
}

// carefulResumeAcked runs before the window grows on an ACK.
func (c *renoSender) carefulResumeAcked(acked protocol.PacketNumber, priorInFlight protocol.ByteCount) {
	switch c.cr.phase {
	case crReconnaissance:
		srtt := c.rttStats.SmoothedRTT()
		if srtt <= 0 {
			return
		}
		// The path is "the same" only when the RTT is within a factor of two.
		if srtt*2 < c.cr.rtt || srtt > 2*c.cr.rtt {
			c.cr.phase = crOff
			return
		}
		if jump := c.cr.cwnd / 2; jump > c.congestionWindow {
			c.congestionWindow = jump
			c.cr.jumpPN = c.largestSentPacketNumber
			c.cr.endPN = protocol.InvalidPacketNumber
			// PipeSize starts at the flight size on entry to the
			// unvalidated phase and grows by what is acknowledged of
			// packets sent after the jump (draft §3.3).
			c.cr.sent, c.cr.pipe = 0, priorInFlight
			c.cr.phase = crUnvalidated
			return
		}
		c.cr.phase = crOff
	case crUnvalidated:
		if c.cr.endPN != protocol.InvalidPacketNumber && acked > c.cr.endPN {
			c.cr.phase = crOff // the whole unvalidated flight arrived: validated
		}
	}
}

// CarefulResumeAcked counts the bytes acknowledged of packets sent after the
// jump: the PipeSize a safe retreat falls back from.
func (c *renoSender) CarefulResumeAcked(number protocol.PacketNumber, bytes protocol.ByteCount) {
	if c.cr.phase == crUnvalidated && number > c.cr.jumpPN {
		c.cr.pipe += bytes
	}
}

// carefulResumeSent ends the unvalidated flight once a jumped window's worth
// of data has been sent after the jump.
func (c *renoSender) carefulResumeSent(pn protocol.PacketNumber, bytes protocol.ByteCount) {
	if c.cr.phase != crUnvalidated || c.cr.endPN != protocol.InvalidPacketNumber || pn <= c.cr.jumpPN {
		return
	}
	c.cr.sent += bytes
	if c.cr.sent >= c.cr.cwnd/2 {
		c.cr.endPN = pn
	}
}

// carefulResumeLost reports whether a loss (or ECN CE) was a safe retreat,
// which replaces the normal reaction: the window falls to
// max(min(PipeSize, jump)/2, the minimum window), PipeSize being the flight
// at the jump plus what was acknowledged of packets sent after it.
func (c *renoSender) carefulResumeLost(lost protocol.PacketNumber) bool {
	switch c.cr.phase {
	case crReconnaissance:
		c.cr.phase = crOff // a loss before the first sample: never jump
	case crUnvalidated:
		// Any loss before the jump is validated retreats to PipeSize/2
		// (the flight at the jump plus what was delivered since), never
		// above half the jumped window, below NewReno's own 0.7 cut.
		if c.cr.endPN == protocol.InvalidPacketNumber || lost <= c.cr.endPN {
			c.cr.phase = crOff
			c.congestionWindow = max(min(c.cr.pipe, c.cr.cwnd/2)/2, c.minCongestionWindow())
			c.slowStartThreshold = c.congestionWindow
			c.largestSentAtLastCutback = c.largestSentPacketNumber
			c.numAckedPackets = 0
			c.undoState.Reset()
			return true
		}
	}
	return false
}

// NewRenoSender makes a new Reno sender
func NewRenoSender(
	rttStats *utils.RTTStats,
	initialMaxDatagramSize protocol.ByteCount,
	qlogger qlogwriter.Recorder,
) *renoSender {
	return newRenoSender(
		rttStats,
		initialMaxDatagramSize,
		initialCongestionWindow*initialMaxDatagramSize,
		qlogger,
	)
}

func newRenoSender(
	rttStats *utils.RTTStats,
	initialMaxDatagramSize,
	initialCongestionWindow protocol.ByteCount,
	qlogger qlogwriter.Recorder,
) *renoSender {
	c := &renoSender{
		rttStats:                 rttStats,
		largestSentPacketNumber:  protocol.InvalidPacketNumber,
		largestAckedPacketNumber: protocol.InvalidPacketNumber,
		largestSentAtLastCutback: protocol.InvalidPacketNumber,
		congestionWindow:         initialCongestionWindow,
		slowStartThreshold:       protocol.MaxByteCount,
		pacer:                    newPacer(initialMaxDatagramSize),
		qlogger:                  qlogger,
		maxDatagramSize:          initialMaxDatagramSize,
	}
	if c.qlogger != nil {
		c.lastState = qlog.CongestionStateSlowStart
		c.qlogger.RecordEvent(qlog.CongestionStateUpdated{
			State: qlog.CongestionStateSlowStart,
		})
	}
	return c
}

// TimeUntilSend returns when the next packet should be sent.
func (c *renoSender) TimeUntilSend() monotime.Time {
	return c.pacer.TimeUntilSend(c.pacingRate())
}

func (c *renoSender) HasPacingBudget(now monotime.Time) bool {
	return c.pacer.Budget(now, c.pacingRate()) >= c.maxDatagramSize
}

func (c *renoSender) maxCongestionWindow() protocol.ByteCount {
	return c.maxDatagramSize * protocol.MaxCongestionWindowPackets
}

func (c *renoSender) minCongestionWindow() protocol.ByteCount {
	return c.maxDatagramSize * minCongestionWindowPackets
}

func (c *renoSender) OnPacketSent(
	sentTime monotime.Time,
	packetNumber protocol.PacketNumber,
	bytes protocol.ByteCount,
	isRetransmittable bool,
) {
	c.pacer.SentPacket(sentTime, bytes, c.pacingRate())
	if !isRetransmittable {
		return
	}
	c.largestSentPacketNumber = packetNumber
	c.hystart.OnPacketSent(packetNumber) // Cuven: patch 26
	if c.cr.phase == crUnvalidated {     // Cuven: patch 12
		c.carefulResumeSent(packetNumber, bytes)
	}
}

func (c *renoSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < c.congestionWindow
}

func (c *renoSender) inRecovery() bool {
	return c.largestAckedPacketNumber != protocol.InvalidPacketNumber && c.largestAckedPacketNumber <= c.largestSentAtLastCutback
}

func (c *renoSender) inSlowStart() bool {
	return c.congestionWindow < c.slowStartThreshold
}

func (c *renoSender) GetCongestionWindow() protocol.ByteCount {
	return c.congestionWindow
}

// Cuven: patch 26. HyStart++ takes the RTT sample; slow start ends after CSS (OnPacketAcked) or on loss.
func (c *renoSender) MaybeExitSlowStart() {
	if c.inSlowStart() {
		c.hystart.OnRTTSample(c.rttStats.LatestRTT(), c.congestionWindow/c.maxDatagramSize)
	}
}

func (c *renoSender) OnPacketAcked(ackedPacketNumber protocol.PacketNumber, priorInFlight protocol.ByteCount) {
	c.largestAckedPacketNumber = max(ackedPacketNumber, c.largestAckedPacketNumber)
	if c.cr.phase != crOff { // Cuven: patch 12
		c.carefulResumeAcked(ackedPacketNumber, priorInFlight)
	}
	if c.inRecovery() {
		return
	}
	c.maybeIncreaseCwnd(priorInFlight)
	if c.inSlowStart() && c.hystart.OnPacketAcked(ackedPacketNumber) { // Cuven: patch 26, CSS confirmed the rise
		c.slowStartThreshold = c.congestionWindow
		c.maybeQlogStateChange(qlog.CongestionStateCongestionAvoidance)
	}
}

func (c *renoSender) OnCongestionEvent(packetNumber protocol.PacketNumber) {
	if c.cr.phase != crOff && c.carefulResumeLost(packetNumber) { // Cuven: patch 12
		return
	}
	// TCP NewReno (RFC6582) says that once a loss occurs, any losses in packets
	// already sent should be treated as a single loss event, since it's expected.
	if packetNumber <= c.largestSentAtLastCutback {
		// Older events are already accounted for in the saved congestion window.
		if c.undoState.IsActive() && packetNumber > c.undoState.largestSentAtLastCutback {
			c.undoState.numCongestionEvents++
		}
		return
	}
	c.undoState = renoUndoState{
		congestionWindow:         c.congestionWindow,
		slowStartThreshold:       c.slowStartThreshold,
		numAckedPackets:          c.numAckedPackets,
		largestSentAtLastCutback: c.largestSentAtLastCutback,
		numCongestionEvents:      1,
	}

	c.maybeQlogStateChange(qlog.CongestionStateRecovery)

	c.congestionWindow = protocol.ByteCount(float64(c.congestionWindow) * renoBeta)
	if minCwnd := c.minCongestionWindow(); c.congestionWindow < minCwnd {
		c.congestionWindow = minCwnd
	}
	c.slowStartThreshold = c.congestionWindow
	c.hystart.reset() // Cuven: patch 26
	c.largestSentAtLastCutback = c.largestSentPacketNumber
	// reset packet count from congestion avoidance mode. We start
	// counting again when we're out of recovery.
	c.numAckedPackets = 0
}

func (c *renoSender) OnSpuriousLoss(packetNumber protocol.PacketNumber) {
	if !c.undoState.IsActive() {
		return
	}
	// only losses counted for this cutback can undo it
	if packetNumber <= c.undoState.largestSentAtLastCutback || packetNumber > c.largestSentAtLastCutback {
		return
	}
	c.undoState.numCongestionEvents--
	if c.undoState.numCongestionEvents > 0 {
		return
	}

	state := c.undoState
	c.undoState.Reset()
	// Regaining the old window usually takes multiple RTTs, making a spurious-loss report this late unlikely.
	if c.congestionWindow > state.congestionWindow {
		return
	}
	c.congestionWindow = state.congestionWindow
	c.slowStartThreshold = state.slowStartThreshold
	c.numAckedPackets = state.numAckedPackets
	c.largestSentAtLastCutback = state.largestSentAtLastCutback
	switch {
	case c.inRecovery():
		c.maybeQlogStateChange(qlog.CongestionStateRecovery)
	case c.inSlowStart():
		c.maybeQlogStateChange(qlog.CongestionStateSlowStart)
	default:
		c.maybeQlogStateChange(qlog.CongestionStateCongestionAvoidance)
	}
}

// Called when we receive an ack. Normal TCP tracks how many packets one ack
// represents, but quic has a separate ack for each packet.
func (c *renoSender) maybeIncreaseCwnd(priorInFlight protocol.ByteCount) {
	// Do not increase the congestion window unless the sender is close to using
	// the current window.
	if !c.isCwndLimited(priorInFlight) {
		c.maybeQlogStateChange(qlog.CongestionStateApplicationLimited)
		return
	}
	if c.congestionWindow >= c.maxCongestionWindow() {
		return
	}
	if c.inSlowStart() {
		// TCP slow start, exponential growth, increase by one for each ACK (a quarter in HyStart++'s CSS).
		c.congestionWindow += c.hystart.growth(c.maxDatagramSize) // Cuven: patch 26
		c.maybeQlogStateChange(qlog.CongestionStateSlowStart)
		return
	}
	// Congestion avoidance
	c.maybeQlogStateChange(qlog.CongestionStateCongestionAvoidance)
	c.numAckedPackets++
	if c.numAckedPackets >= uint64(c.congestionWindow/c.maxDatagramSize) {
		c.congestionWindow += c.maxDatagramSize
		c.numAckedPackets = 0
	}
}

func (c *renoSender) isCwndLimited(bytesInFlight protocol.ByteCount) bool {
	if bytesInFlight >= c.congestionWindow {
		return true
	}
	availableBytes := c.congestionWindow - bytesInFlight
	slowStartLimited := c.inSlowStart() && bytesInFlight > c.congestionWindow/2
	return slowStartLimited || availableBytes <= maxBurstPackets*c.maxDatagramSize
}

// bandwidthEstimate returns the current bandwidth estimate
func (c *renoSender) bandwidthEstimate() bandwidth {
	srtt := c.rttStats.SmoothedRTT()
	if srtt == 0 {
		// This should never happen, but if it does, avoid division by zero.
		srtt = protocol.TimerGranularity
	}
	return bandwidthFromDelta(c.congestionWindow, srtt)
}

func (c *renoSender) pacingRate() bandwidth {
	if c.inSlowStart() {
		// Allow slow start to double the sending rate every RTT.
		return 2 * c.bandwidthEstimate()
	}
	// Allow for RTT variations when filling the congestion window.
	return c.bandwidthEstimate() * 5 / 4
}

func (c *renoSender) maybeQlogStateChange(new qlog.CongestionState) {
	if c.qlogger == nil || new == c.lastState {
		return
	}
	c.qlogger.RecordEvent(qlog.CongestionStateUpdated{State: new})
	c.lastState = new
}

func (c *renoSender) SetMaxDatagramSize(s protocol.ByteCount) {
	cwndIsMinCwnd := c.congestionWindow == c.minCongestionWindow()
	c.maxDatagramSize = s
	if cwndIsMinCwnd {
		c.congestionWindow = c.minCongestionWindow()
	}
	c.pacer.SetMaxDatagramSize(s)
}

// Cuven: PacingRateBytes is the rate the sender paces at, in bytes per
// second (patch 19's Controller.PacingRate).
func (c *renoSender) PacingRateBytes() float64 { return float64(c.pacingRate() / bytesPerSecond) }

// Cuven: InSlowStart reports whether the sender is in slow start (patch 19's tests).
func (c *renoSender) InSlowStart() bool { return c.inSlowStart() }
