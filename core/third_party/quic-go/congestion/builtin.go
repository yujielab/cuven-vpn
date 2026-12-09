package congestion

import (
	"time"

	icc "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/congestion/bbr"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// NewReno is quic-go's NewReno (without careful resume, which only applies to a connection's start) as a
// Controller. It needs the connection's own RTT statistics (State.RTT), as every Controller from a connection gets.
func NewReno() Controller { return &builtin{bbr: false} }

// BBRv1 is the fork's BBRv1 (Config.CongestionControlBBR) as a Controller.
func BBRv1() Controller { return &builtin{bbr: true} }

// BBRv1BDPProbe is BBRv1 whose PROBE_RTT keeps 0.75 of the estimated BDP in
// flight instead of 4 packets, as QUICHE's BBRv1 does with
// probe_rtt_based_on_bdp (Cuven: patch 29). PROBE_RTT then costs a quarter of
// the line for about 200 ms every 10 s instead of nearly all of it.
func BBRv1BDPProbe() Controller { return &builtin{bbr: true, probeRttGain: 0.75} }

// BBROptions are BBRv1's variants (Cuven: patches 29 and 36); the zero value is BBRv1().
type BBROptions struct {
	// ProbeRTTGain, when above 0, is the share of the estimated BDP PROBE_RTT keeps in flight (BBRv1BDPProbe: 0.75).
	ProbeRTTGain float64
	// MinRTTConfirm: an RTT sample within max(1/32 of the minimum RTT, 1 ms) of the minimum renews its timestamp, so
	// PROBE_RTT is skipped while the path's queue is seen (nearly) empty anyway. The minimum itself only ever falls.
	MinRTTConfirm bool
	// DrainToTarget keeps PROBE_BW's low gain until the bytes in flight are down to the estimated BDP.
	DrainToTarget bool
	// DrainMaxRounds (Cuven: patch 47), with DrainToTarget, holds the low gain for at most this many gain-cycle
	// phases past the drain phase; 0: until the bytes in flight are down to the BDP (patch 36).
	DrainMaxRounds int
}

// BBRv1With is BBRv1 with o (Cuven: patch 36).
func BBRv1With(o BBROptions) Controller {
	return &builtin{bbr: true, probeRttGain: o.ProbeRTTGain, rttConfirm: o.MinRTTConfirm, drainToTarget: o.DrainToTarget,
		drainMaxRounds: o.DrainMaxRounds}
}

// BBRPhaser is implemented by the BBRv1 controllers (Cuven: patch 36): startup is true until the sender has left
// STARTUP and DRAIN, probeRTT in PROBE_RTT, and pacingGain is the gain now applied (1.25 in PROBE_BW's probe, 0.75
// in its drain). It is read on the connection's run loop, like every Controller method.
type BBRPhaser interface {
	BBRPhase() (startup, probeRTT bool, pacingGain float64)
}

// builtinSender is what the built-in senders implement beside icc.SendAlgorithm.
type builtinSender interface {
	icc.SendAlgorithm
	PacingRateBytes() float64
}

// builtin adapts one of the fork's own senders. Start makes a new one, so a path migration starts it afresh.
type builtin struct {
	bbr          bool
	probeRttGain float64 // BBRv1BDPProbe
	// Cuven: patch 36 (BBROptions).
	rttConfirm, drainToTarget bool
	drainMaxRounds            int // Cuven: patch 47
	s                         builtinSender
	ex                        icc.SendAlgorithmEx // s, when it takes the bytes in flight and ACK events (BBR)
	// skipped are the probe-abandoned losses not forwarded, in the ack handler's order and bound (MaxAbandoned), so
	// their spurious reports are not forwarded either: the sender run directly hears of neither.
	skipped []int64
}

type fixedClock monotime.Time

func (c fixedClock) Now() monotime.Time { return monotime.Time(c) }

func (b *builtin) Start(st State) {
	b.skipped = b.skipped[:0]       // the ack handler forgets its abandoned packets on a migration too
	rtt := st.RTT.(*utils.RTTStats) // the connection's own
	size := protocol.ByteCount(st.MaxDatagramSize)
	if b.bbr {
		s := bbr.NewBbrSender(fixedClock(monotime.FromTime(st.Now)), size, bbr.ProfileStandard)
		s.SetRTTStatsProvider(rtt)
		s.SetProbeRTTGain(b.probeRttGain)
		s.SetMinRTTConfirm(b.rttConfirm) // Cuven: patch 36
		if b.drainToTarget {
			s.SetDrainToTarget(true)
			s.SetDrainMaxRounds(b.drainMaxRounds) // Cuven: patch 47
		}
		b.s, b.ex = s, s
		return
	}
	b.s, b.ex = icc.NewRenoSender(rtt, size, nil), nil
}

func (b *builtin) OnPacketSent(p SentPacket) {
	t, pn, size := monotime.FromTime(p.Time), protocol.PacketNumber(p.PacketNumber), protocol.ByteCount(p.Bytes)
	if b.ex != nil {
		b.ex.OnPacketSentInFlight(t, protocol.ByteCount(p.PriorInFlight), pn, size, p.AckEliciting)
		return
	}
	b.s.OnPacketSent(t, pn, size, p.AckEliciting)
}

func (b *builtin) OnRTTUpdated() { b.s.MaybeExitSlowStart() }

func (b *builtin) OnCongestionEvent(pn int64, _ bool) {
	b.s.OnCongestionEvent(protocol.PacketNumber(pn))
}

func (b *builtin) OnPacketAcked(pn int64, priorInFlight int) {
	b.s.OnPacketAcked(protocol.PacketNumber(pn), protocol.ByteCount(priorInFlight))
}

// Resume arms careful resume (Resumer) on the fork's own sender: NewReno's patch 12, BBRv1's LOSSY-5.
func (b *builtin) Resume(cwnd int, rtt time.Duration) {
	if cr, ok := b.s.(icc.CarefulResumer); ok && cwnd > 0 {
		cr.SetCarefulResume(protocol.ByteCount(cwnd), rtt)
	}
}

func (b *builtin) OnAckEvent(e AckEvent) {
	if cr, ok := b.s.(icc.CarefulResumer); ok { // PipeSize of careful resume: what was delivered after the jump
		for _, p := range e.Acked {
			cr.CarefulResumeAcked(protocol.PacketNumber(p.PacketNumber), protocol.ByteCount(p.Bytes))
		}
	}
	// NoCongestion losses are skipped; the abandoned ones, which alone may be reported spurious, are remembered as
	// the ack handler does, so their spurious reports are skipped too, whichever sender this is (NewReno takes no
	// ACK events, but hears spurious losses).
	for _, p := range e.Lost {
		if p.Abandoned {
			if len(b.skipped) == MaxAbandoned {
				b.skipped = b.skipped[1:]
			}
			b.skipped = append(b.skipped, p.PacketNumber)
		}
	}
	if b.ex == nil {
		return
	}
	acked := make([]icc.AckedPacketInfo, len(e.Acked))
	for i, p := range e.Acked {
		acked[i] = icc.AckedPacketInfo{PacketNumber: protocol.PacketNumber(p.PacketNumber), BytesAcked: protocol.ByteCount(p.Bytes)}
	}
	lost := make([]icc.LostPacketInfo, 0, len(e.Lost))
	for _, p := range e.Lost {
		if p.NoCongestion { // the sender run directly never hears of it
			continue
		}
		lost = append(lost, icc.LostPacketInfo{PacketNumber: protocol.PacketNumber(p.PacketNumber), BytesLost: protocol.ByteCount(p.Bytes)})
	}
	if len(acked) == 0 && len(lost) == 0 {
		return // as the ack handler does for an empty event
	}
	b.ex.OnCongestionEventEx(protocol.ByteCount(e.PriorInFlight), monotime.FromTime(e.Time), acked, lost)
}

func (b *builtin) OnSpuriousLoss(pn int64) {
	for i, s := range b.skipped {
		if s == pn { // a loss it never heard of
			b.skipped = append(b.skipped[:i], b.skipped[i+1:]...)
			return
		}
	}
	b.s.OnSpuriousLoss(protocol.PacketNumber(pn))
}
func (b *builtin) OnPTO(time.Time) {}
func (b *builtin) SetMaxDatagramSize(size int) {
	b.s.SetMaxDatagramSize(protocol.ByteCount(size))
}
func (b *builtin) Window() int               { return int(b.s.GetCongestionWindow()) }
func (b *builtin) CanSend(inFlight int) bool { return b.s.CanSend(protocol.ByteCount(inFlight)) }
func (b *builtin) PacingRate() float64       { return b.s.PacingRateBytes() }

// ExcludesBypass: NewReno leaves patch 15's bypass out of its window; BBR's samples include it.
func (b *builtin) ExcludesBypass() bool { return !b.bbr }

// The built-in senders pace themselves.
func (b *builtin) TimeUntilSend() time.Time { return b.s.TimeUntilSend().ToTime() }
func (b *builtin) HasPacingBudget(now time.Time) bool {
	return b.s.HasPacingBudget(monotime.FromTime(now))
}

// BBRPhase implements BBRPhaser (Cuven: patch 36); NewReno, and a controller not started yet, report no phase.
func (b *builtin) BBRPhase() (startup, probeRTT bool, pacingGain float64) {
	if p, ok := b.s.(interface {
		Phase() (bool, bool, float64)
	}); ok {
		return p.Phase()
	}
	return false, false, 1
}
