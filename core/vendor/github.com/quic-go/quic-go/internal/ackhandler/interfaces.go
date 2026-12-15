package ackhandler

import (
	qcc "github.com/quic-go/quic-go/congestion"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// SentPacketHandler handles ACKs received for outgoing packets
type SentPacketHandler interface {
	// SentPacket may modify the packet
	SentPacket(t monotime.Time, pn, largestAcked protocol.PacketNumber, streamFrames []StreamFrame, frames []Frame, encLevel protocol.EncryptionLevel, ecn protocol.ECN, size protocol.ByteCount, isPathMTUProbePacket, isPathProbePacket bool)
	// ReceivedAck processes an ACK frame.
	// It does not store a copy of the frame.
	ReceivedAck(f *wire.AckFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time) (bool /* 1-RTT packet acked */, error)
	ReceivedPacket(protocol.EncryptionLevel, monotime.Time)
	ReceivedBytes(_ protocol.ByteCount, rcvTime monotime.Time)
	DropPackets(_ protocol.EncryptionLevel, rcvTime monotime.Time)
	ResetForRetry(rcvTime monotime.Time)

	// The SendMode determines if and what kind of packets can be sent.
	SendMode(now monotime.Time) SendMode
	// TimeUntilSend is the time when the next packet should be sent.
	// It is used for pacing packets.
	TimeUntilSend() monotime.Time
	SetMaxDatagramSize(count protocol.ByteCount)

	// only to be called once the handshake is complete
	QueueProbePacket(protocol.PacketNumberSpace) bool /* was a packet queued */

	ECNMode(isShortHeaderPacket bool) protocol.ECN // isShortHeaderPacket should only be true for non-coalesced 1-RTT packets
	PeekPacketNumber(protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen)
	PopPacketNumber(protocol.PacketNumberSpace) protocol.PacketNumber

	GetLossDetectionTimeout() monotime.Time
	OnLossDetectionTimeout(now monotime.Time) error

	MigratedPath(now monotime.Time, initialMaxPacketSize protocol.ByteCount)
	// Cuven: SetCarefulResume arms patch 12 on the congestion controller, if
	// it supports careful resume (NewReno; not BBR).
	SetCarefulResume(cwnd protocol.ByteCount, rtt time.Duration)
	// Cuven: CanSendBypass reports whether patch 15 may send a packet
	// outside the congestion window: only while fewer than
	// MaxOutstandingSentPackets are tracked, so the bypass never drives the
	// handler to SendNone (no ACKs, no PTO probes), and not once feedback has
	// stopped: after a PTO until an ACK arrives, or while the oldest
	// outstanding packet is a PTO old with nothing acknowledged since.
	CanSendBypass(now monotime.Time) bool
	// Cuven: SetCongestionControl installs c (patch 19); it is started with the
	// connection's RTT statistics and bytes in flight, and again after a path
	// migration. A controller that fails its start is not installed
	// (ErrControllerStart): the connection keeps its sender.
	SetCongestionControl(c qcc.Controller, now monotime.Time) error
	// Cuven: patch 19. OnAppLimited is called when the 1-RTT send loop had nothing to send while the send mode
	// allowed it (congestion.AppLimitedAware).
	OnAppLimited()
	// Cuven: patch 40. DuplicateTail sends the stream data of the outstanding 1-RTT packets once more (newest first), within a token budget that refills at rate times the bytes sent, up to burst. It
	// returns the stream bytes queued again (cuven_taildup.go).
	DuplicateTail(now monotime.Time, rate float64, burst protocol.ByteCount) protocol.ByteCount
	// Cuven: FeedbackStopped is the feedback part of CanSendBypass.
	FeedbackStopped(now monotime.Time) bool
	// Cuven: patch 37. SetProbeCeiling arms the probe ceiling (Config.ProbeCeiling): demand is read on every PTO.
	SetProbeCeiling(ceiling, window time.Duration, demand *atomic.Bool)
	// Cuven: patch 45. SetProbeJitter spreads each capped interval over ceiling ± jitter (Config.ProbeCeilingJitter).
	SetProbeJitter(jitter time.Duration)
	// Cuven: patch 46. SetProbeSplit sends one probe per PTO and doubles every second one (Config.ProbeSplit).
	SetProbeSplit(on bool)
	// Cuven: patch 58. SetProbeOnHeard answers the first packet heard while PTOs run with one probe, the timer
	// untouched (Config.ProbeOnHeard); ProbeNow queues one such probe on the application's word (Conn.ProbeNow).
	SetProbeOnHeard(on *atomic.Bool)
	ProbeNow() bool
}
