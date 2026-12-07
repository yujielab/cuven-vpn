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
	// NoCongestion: the packet left bytes in flight without being a congestion signal: a PTO probe abandoned the
	// oldest packet (nothing new to send), or a path MTU probe was lost. No OnCongestionEvent precedes it, and
	// quic-go's own senders never hear of it; a controller should drop the packet from its books and not react to
	// it as congestion. A probe-abandoned packet may later be reported by OnSpuriousLoss (it was only delayed); a
	// lost MTU probe never is (quic-go does not resurrect it). NewReno() and BBRv1() skip both, and the spurious
	// report of a packet they skipped.
	NoCongestion bool
	// Abandoned: a PTO probe abandoned the packet (NoCongestion is set too). Only such a packet may later be
	// reported by OnSpuriousLoss: once, if it is acknowledged before MaxAbandoned later abandons and before a path
	// migration; otherwise never (conservative: the loss stands). A lost MTU probe is NoCongestion without it.
	Abandoned bool
}

// MaxAbandoned bounds the probe-abandoned packets whose late ACK is reported as a spurious loss.
const MaxAbandoned = 64

// AckEvent is one ACK frame's outcome, or one loss timer's: what it newly acknowledged and newly declared lost (in
// flight packets only), after the per-packet calls for them. A third kind carries no per-packet calls: a PTO probe
// that abandons the oldest packet (Lost only, NoCongestion, no OnCongestionEvent before it; it may later be
// reported spurious), and a lost path MTU probe (a NoCongestion entry, in a loss event or alone). Time is when the
// event was made; for a probe-abandoned packet that is the moment it was abandoned, not the PTO's deadline.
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
// before Start may be acknowledged or lost afterwards. Packets that leave bytes in flight without a congestion
// signal (a PTO probe abandoning the oldest packet, a lost path MTU probe) are reported only in an AckEvent, as Lost
// entries marked NoCongestion, with no OnCongestionEvent before them; a probe-abandoned one may later be reported
// by OnSpuriousLoss.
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
	// OnSpuriousLoss: a packet declared lost (by loss detection, or abandoned by a PTO probe) was acknowledged after
	// all.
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

// AppLimitedAware is a Controller told when the connection is application-limited: the send loop had nothing to
// send while the controller allowed sending (its window and pacing budget, and the ack handler's limits), so the
// packets in flight say nothing about the path's capacity (BBR draft, §4.1.2.4). bytesInFlight is the ack handler's,
// as passed to CanSend. It is called on the connection's run loop each time the 1-RTT send loop runs dry, so it can
// be called often while the application is idle; it is never called while the controller blocks sending, before the
// handshake is confirmed, or for NewReno after a fallback. NewReno() and BBRv1() do not implement it (BBRv1 detects
// app-limited phases itself). A wrapper must forward it.
type AppLimitedAware interface {
	OnAppLimited(bytesInFlight int)
}

// SelfPacing is a Controller that paces itself. Otherwise the connection paces at PacingRate with quic-go's token
// bucket.
type SelfPacing interface {
	// TimeUntilSend is when the next packet may be sent; the zero time means now.
	TimeUntilSend() time.Time
	HasPacingBudget(now time.Time) bool
}

// Resumer is a Controller that takes careful resume (Cuven: patches 12 and 19, LOSSY-5): a previous connection's or
// path's congestion window (bytes) and smoothed RTT, armed when the connection or Conn.ArmCarefulResume asks. The
// controller then follows draft-ietf-tsvwg-careful-resume: it jumps to half the window only once its own smoothed
// RTT is within a factor of two of rtt, paces the jump, and retreats on a loss in the unvalidated flight. Resume
// runs on the run loop like every other method; values that would not raise the window, or arrive after the
// controller left slow start (STARTUP), are ignored. NewReno() and BBRv1() implement it. A wrapper must forward it.
type Resumer interface {
	Resume(cwnd int, rtt time.Duration)
}
