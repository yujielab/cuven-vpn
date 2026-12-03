// Package congestion is Cuven's patch 19: a public congestion controller interface. A connection runs quic-go's own
// NewReno (or BBRv1 with Config.CongestionControlBBR) unless Conn.SetCongestionControl installs a Controller after
// the handshake is confirmed. NewReno and BBRv1 are Controllers too, so a connection can switch back.
package congestion

import (
	"time"
)

// SentPacket is a packet the connection sent.
type SentPacket struct {
	Time         time.Time
	PacketNumber int64
	Bytes        int
	// PriorInFlight is the bytes in flight before this packet (it is not included).
	PriorInFlight int
	// AckEliciting packets count in bytes in flight.
	AckEliciting bool
}

// AckedPacket and LostPacket are packets an ACK frame acknowledged, or loss detection declared lost.
type AckedPacket struct {
	PacketNumber int64
	Bytes        int
}

type LostPacket struct {
	PacketNumber int64
	Bytes        int
}

// AckEvent is one ACK frame's outcome, or one loss timer's: what it newly acknowledged and newly declared lost (in
// flight packets only), after the per-packet calls for them.
type AckEvent struct {
	Time          time.Time
	PriorInFlight int
	Acked         []AckedPacket
	Lost          []LostPacket
}

// RTT is the connection's RTT statistics, live.
type RTT interface {
	SmoothedRTT() time.Duration
	MinRTT() time.Duration
	LatestRTT() time.Duration
}

// State is what a Controller takes over when it starts: on installation, and again after a path migration (when
// it must forget the old path). RTT is the connection's live statistics: read it only from the Controller's own
// methods, which run on the connection's run loop, never from another goroutine.
type State struct {
	Now             time.Time
	RTT             RTT
	BytesInFlight   int
	MaxDatagramSize int
}

// Controller is a congestion controller. The connection calls it from its run loop only, never concurrently, in
// this order for one ACK frame: OnRTTUpdated (when the frame gave an RTT sample), OnCongestionEvent for an ECN CE
// increase, OnCongestionEvent per lost packet, OnPacketAcked per acknowledged packet, then OnAckEvent. Packets sent
// before Start may be acknowledged or lost afterwards.
//
// A Controller that panics, or reports a window ≤ 0 or a pacing rate that is not a finite number, is
// replaced by NewReno for the rest of the connection (ConnectionStats.CCFallbacks); so is a pacing rate below one
// maximum-size packet per 64 s (a unit error that would wedge the connection). A wrapper around a Controller must forward the optional interfaces (SelfPacing,
// BypassExcluding) it should keep.
type Controller interface {
	Start(State)
	OnPacketSent(SentPacket)
	// OnRTTUpdated: the RTT statistics took a new sample.
	OnRTTUpdated()
	// OnCongestionEvent: a packet was declared lost, or (ecn) an ACK reported more ECN CE marks; pn is the lost
	// packet, or the ACK's largest acknowledged.
	OnCongestionEvent(pn int64, ecn bool)
	OnPacketAcked(pn int64, priorInFlight int)
	OnAckEvent(AckEvent)
	// OnSpuriousLoss: a packet declared lost was acknowledged after all.
	OnSpuriousLoss(pn int64)
	// OnPTO: a probe timeout fired.
	OnPTO(now time.Time)
	SetMaxDatagramSize(size int)

	// Window is the congestion window in bytes.
	Window() int
	// CanSend reports whether a packet may be sent with inFlight bytes in flight.
	CanSend(inFlight int) bool
	// PacingRate is the rate packets are paced at, in bytes per second.
	PacingRate() float64
}

// BypassExcluding is a Controller whose window leaves out patch 15's bypass packets: the connection then admits
// other packets on the bytes in flight minus the bypass's, so the bypass never holds stream and control frames
// behind it. Fit for a loss-based controller (NewReno: 「断路器」). A controller that does not implement it, or
// reports false, counts the bypass in its window, as a controller whose bandwidth samples include the bypass must
// (BBR): otherwise the bypass is sent on top of a window sized for the whole path.
type BypassExcluding interface {
	ExcludesBypass() bool
}

// SelfPacing is a Controller that paces itself. Otherwise the connection paces at PacingRate with quic-go's token
// bucket.
type SelfPacing interface {
	// TimeUntilSend is when the next packet may be sent; the zero time means now.
	TimeUntilSend() time.Time
	HasPacingBudget(now time.Time) bool
}
