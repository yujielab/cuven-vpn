package ackhandler

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

const reorderingThreshold = 1

// The receivedPacketTracker tracks packets for the Initial and Handshake packet number space.
// Every received packet is acknowledged immediately.
type receivedPacketTracker struct {
	ect0, ect1, ecnce uint64

	packetHistory receivedPacketHistory

	lastAck   *wire.AckFrame
	hasNewAck bool // true as soon as we received an ack-eliciting new packet
}

func newReceivedPacketTracker() *receivedPacketTracker {
	return &receivedPacketTracker{packetHistory: *newReceivedPacketHistory()}
}

func (h *receivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, ackEliciting bool) error {
	if isNew := h.packetHistory.ReceivedPacket(pn); !isNew {
		return fmt.Errorf("receivedPacketTracker BUG: ReceivedPacket called for old / duplicate packet %d", pn)
	}

	//nolint:exhaustive // Only need to count ECT(0), ECT(1) and ECN-CE.
	switch ecn {
	case protocol.ECT0:
		h.ect0++
	case protocol.ECT1:
		h.ect1++
	case protocol.ECNCE:
		h.ecnce++
	}
	if !ackEliciting {
		return nil
	}
	h.hasNewAck = true
	return nil
}

func (h *receivedPacketTracker) GetAckFrame() *wire.AckFrame {
	if !h.hasNewAck {
		return nil
	}

	// This function always returns the same ACK frame struct, filled with the most recent values.
	ack := h.lastAck
	if ack == nil {
		ack = &wire.AckFrame{}
	}
	ack.Reset()
	ack.ECT0 = h.ect0
	ack.ECT1 = h.ect1
	ack.ECNCE = h.ecnce
	for r := range h.packetHistory.Backward() {
		ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: r.Start, Largest: r.End})
	}

	h.lastAck = ack
	h.hasNewAck = false
	return ack
}

func (h *receivedPacketTracker) IsPotentiallyDuplicate(pn protocol.PacketNumber) bool {
	return h.packetHistory.IsPotentiallyDuplicate(pn)
}

// MaxAckDelay is the maximum time by which we delay sending ACKs.
const MaxAckDelay = 25 * time.Millisecond

// number of ack-eliciting packets received before sending an ACK
const packetsBeforeAck = 2

// Cuven: patch 28, ACK decimation as Chromium's QUICHE does it.
const (
	ackDecimationAfter = 100 // ack-eliciting packets before decimation starts
	ackDecimationEvery = 10  // then an ACK every this many
)

// The appDataReceivedPacketTracker tracks packets received in the Application Data packet number space.
// It waits until at least 2 packets were received before queueing an ACK, or until the max_ack_delay was reached.
type appDataReceivedPacketTracker struct {
	receivedPacketTracker

	largestObservedRcvdTime monotime.Time

	largestObserved protocol.PacketNumber
	ignoreBelow     protocol.PacketNumber

	// Cuven: missing, when set, counts packet numbers skipped by a newer packet,
	// less those that arrived late; observed is set by the first packet.
	missing  *atomic.Int64
	observed bool

	ackQueued bool // true if we need send a new ACK

	ackElicitingPacketsReceivedSinceLastAck int
	ackAlarm                                monotime.Time

	// Cuven: patch 28. decimateRTT, when set, turns ACK decimation on; it
	// returns the minimum RTT (0 before a sample). ackElicitingReceived counts
	// ack-eliciting packets up to ackDecimationAfter.
	decimateRTT          func() time.Duration
	ackElicitingReceived int

	// Cuven: patch 52. lossPause, when set, pauses decimation while the
	// peer's packets show gaps: every lossWindow packets received, paused is
	// set when the gaps were at least lossPauseShare of them, and cleared
	// otherwise.
	lossPause        bool
	winPkts, winGaps int
	paused           bool
	pauseSeen        bool // a packet was counted

	logger utils.Logger
}

func newAppDataReceivedPacketTracker(logger utils.Logger) *appDataReceivedPacketTracker {
	h := &appDataReceivedPacketTracker{
		receivedPacketTracker: *newReceivedPacketTracker(),
		logger:                logger,
	}
	return h
}

func (h *appDataReceivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, rcvTime monotime.Time, ackEliciting bool) error {
	if err := h.receivedPacketTracker.ReceivedPacket(pn, ecn, ackEliciting); err != nil {
		return err
	}
	// Cuven: the receiver's view of loss on the path from the peer, which the
	// sender-side PacketsLost never shows.
	if h.missing != nil {
		switch {
		case !h.observed:
			h.observed = true
		case pn > h.largestObserved+1:
			h.missing.Add(int64(pn - h.largestObserved - 1))
		case pn < h.largestObserved:
			h.missing.Add(-1)
		}
	}
	if h.lossPause { // Cuven: patch 52
		h.notePause(pn)
	}
	if pn >= h.largestObserved {
		h.largestObserved = pn
		h.largestObservedRcvdTime = rcvTime
	}
	if !ackEliciting {
		return nil
	}
	h.ackElicitingPacketsReceivedSinceLastAck++
	if h.ackElicitingReceived < ackDecimationAfter {
		h.ackElicitingReceived++
	}
	isMissing := h.isMissing(pn)
	if !h.ackQueued && h.shouldQueueACK(pn, ecn, isMissing) {
		h.ackQueued = true
		h.ackAlarm = 0 // cancel the ack alarm
	}
	if !h.ackQueued {
		// No ACK queued, but we'll need to acknowledge the packet after max_ack_delay.
		// Decimating, the delay runs from the first packet the ACK will cover, as in QUICHE; otherwise from the last.
		delay := h.ackDelay()
		if h.ackAlarm.IsZero() || !h.decimating() {
			h.ackAlarm = rcvTime.Add(delay)
		}
		if h.logger.Debug() {
			h.logger.Debugf("\tSetting ACK timer to %s", delay)
		}
	}
	return nil
}

// decimating reports whether ACK decimation is on and has started (patch 28),
// and is not paused for loss (patch 52).
func (h *appDataReceivedPacketTracker) decimating() bool {
	return h.decimateRTT != nil && h.ackElicitingReceived >= ackDecimationAfter && !h.paused
}

// Cuven: patch 52. The window and the share of gaps that pause decimation.
const (
	lossWindow     = 256
	lossPauseShare = 0.01
)

// notePause counts pn, received before largestObserved takes it, in the loss
// window, and judges the window once it is full (patch 52).
func (h *appDataReceivedPacketTracker) notePause(pn protocol.PacketNumber) {
	h.winPkts++
	if h.pauseSeen && pn > h.largestObserved+1 {
		h.winGaps += int(pn - h.largestObserved - 1)
	}
	h.pauseSeen = true
	if h.winPkts < lossWindow {
		return
	}
	h.paused = float64(h.winGaps) >= lossPauseShare*float64(h.winPkts)
	h.winPkts, h.winGaps = 0, 0
}

// ackDelay is how long an ack-eliciting packet may wait for its ACK. While
// decimating it is a quarter of the minimum RTT, between QUICHE's alarm
// granularity (1 ms) and MaxAckDelay.
func (h *appDataReceivedPacketTracker) ackDelay() time.Duration {
	if h.decimating() {
		if m := h.decimateRTT(); m > 0 {
			return max(min(MaxAckDelay, m/4), time.Millisecond)
		}
	}
	return MaxAckDelay
}

// IgnoreBelow sets a lower limit for acknowledging packets.
// Packets with packet numbers smaller than p will not be acked.
func (h *appDataReceivedPacketTracker) IgnoreBelow(pn protocol.PacketNumber) {
	if pn <= h.ignoreBelow {
		return
	}
	h.ignoreBelow = pn
	h.packetHistory.DeleteBelow(pn)
	if h.logger.Debug() {
		h.logger.Debugf("\tIgnoring all packets below %d.", pn)
	}
}

// isMissing says if a packet was reported missing in the last ACK.
func (h *appDataReceivedPacketTracker) isMissing(p protocol.PacketNumber) bool {
	if h.lastAck == nil || p < h.ignoreBelow {
		return false
	}
	return p < h.lastAck.LargestAcked() && !h.lastAck.AcksPacket(p)
}

func (h *appDataReceivedPacketTracker) hasNewMissingPackets() bool {
	if h.lastAck == nil {
		return false
	}
	if h.largestObserved < reorderingThreshold {
		return false
	}
	highestMissing := h.packetHistory.HighestMissingUpTo(h.largestObserved - reorderingThreshold)
	if highestMissing == protocol.InvalidPacketNumber {
		return false
	}
	if highestMissing < h.lastAck.LargestAcked() {
		// the packet was already reported missing in the last ACK
		return false
	}
	return highestMissing > h.lastAck.LargestAcked()-reorderingThreshold
}

func (h *appDataReceivedPacketTracker) shouldQueueACK(pn protocol.PacketNumber, ecn protocol.ECN, wasMissing bool) bool {
	// Send an ACK if this packet was reported missing in an ACK sent before.
	// Ack decimation with reordering relies on the timer to send an ACK, but if
	// missing packets we reported in the previous ACK, send an ACK immediately.
	if wasMissing {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because packet %d was missing before.", pn)
		}
		return true
	}

	// send an ACK every 2 ack-eliciting packets (every 10 when decimating)
	threshold := packetsBeforeAck
	if h.decimating() {
		threshold = ackDecimationEvery
	}
	if h.ackElicitingPacketsReceivedSinceLastAck >= threshold {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because %d packets were received after the last ACK (threshold: %d).", h.ackElicitingPacketsReceivedSinceLastAck, threshold)
		}
		return true
	}

	// queue an ACK if there are new missing packets to report
	if h.hasNewMissingPackets() {
		h.logger.Debugf("\tQueuing ACK because there's a new missing packet to report.")
		return true
	}

	// queue an ACK if the packet was ECN-CE marked
	if ecn == protocol.ECNCE {
		h.logger.Debugf("\tQueuing ACK because the packet was ECN-CE marked.")
		return true
	}
	return false
}

func (h *appDataReceivedPacketTracker) GetAckFrame(now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	if onlyIfQueued && !h.ackQueued {
		if h.ackAlarm.IsZero() || h.ackAlarm.After(now) {
			return nil
		}
		if h.logger.Debug() && !h.ackAlarm.IsZero() {
			h.logger.Debugf("Sending ACK because the ACK timer expired.")
		}
	}
	ack := h.receivedPacketTracker.GetAckFrame()
	if ack == nil {
		return nil
	}
	ack.DelayTime = max(0, now.Sub(h.largestObservedRcvdTime))
	h.ackQueued = false
	h.ackAlarm = 0
	h.ackElicitingPacketsReceivedSinceLastAck = 0
	return ack
}

func (h *appDataReceivedPacketTracker) GetAlarmTimeout() monotime.Time { return h.ackAlarm }
