package ackhandler

import (
	"errors"
	"math"
	"time"

	"github.com/quic-go/quic-go/congestion"
	icc "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlogwriter"
)

// Cuven: patch 19. controllerSender runs a public congestion.Controller as the ack handler's sender. Every call is
// guarded: a Controller that panics, or reports a window ≤ 0 or a pacing rate that is not a finite number of at least
// one packet per minRateInterval,
// is replaced by NewReno for the rest of the connection (ConnectionStats.CCFallbacks).
type controllerSender struct {
	c              congestion.Controller
	selfPaced      congestion.SelfPacing      // c, when it paces itself
	pacer          *icc.RatePacer             // otherwise
	excludesBypass bool                       // c leaves patch 15's bypass out of its window (congestion.BypassExcluding)
	appLimited     congestion.AppLimitedAware // c, when it wants the app-limited signal

	rttStats        *utils.RTTStats
	connStats       *utils.ConnectionStats
	maxDatagramSize protocol.ByteCount

	fallback icc.SendAlgorithm // NewReno, once c failed
	qlogger  qlogwriter.Recorder
	// installing: a failure now refuses the install (startFresh) and is no fallback.
	installing bool
	// noBudgetAt: the last pacing check of a self-pacing controller found no budget at this time; any event since
	// clears it.
	noBudgetAt monotime.Time
}

// windowExcludesBypass reports whether the window in effect leaves patch 15's bypass out: the controller's choice,
// and NewReno's (yes) after a fallback.
func (s *controllerSender) windowExcludesBypass() bool { return s.fallback != nil || s.excludesBypass }

var _ icc.SendAlgorithmEx = &controllerSender{}
var _ icc.CarefulResumer = &controllerSender{}

// SetCarefulResume forwards careful resume (patch 12, LOSSY-5) to a controller that takes it (congestion.Resumer),
// or to NewReno after a fallback.
func (s *controllerSender) SetCarefulResume(cwnd protocol.ByteCount, rtt time.Duration) {
	if s.fallback != nil {
		if cr, ok := s.fallback.(icc.CarefulResumer); ok {
			cr.SetCarefulResume(cwnd, rtt)
		}
		return
	}
	if r, ok := s.c.(congestion.Resumer); ok {
		s.call(func() { r.Resume(int(cwnd), rtt) })
	}
}

// CarefulResumeAcked: a Controller counts PipeSize from its AckEvents; only NewReno after a fallback hears it here.
func (s *controllerSender) CarefulResumeAcked(number protocol.PacketNumber, bytes protocol.ByteCount) {
	if s.fallback != nil {
		if cr, ok := s.fallback.(icc.CarefulResumer); ok {
			cr.CarefulResumeAcked(number, bytes)
		}
	}
}

// minRateInterval: a controller must pace at least one maximum-size packet per this interval.
const minRateInterval = 64 * time.Second

// minPacingWait is the least a self-pacing controller without budget makes the connection wait (quic-go's
// minPacingDelay).
const minPacingWait = time.Millisecond

func newControllerSender(c congestion.Controller, rttStats *utils.RTTStats, connStats *utils.ConnectionStats,
	maxDatagramSize protocol.ByteCount) *controllerSender {
	// Type assertions only: every method of c runs inside call (ExcludesBypass in startFresh).
	s := &controllerSender{c: c, rttStats: rttStats, connStats: connStats, maxDatagramSize: maxDatagramSize}
	s.selfPaced, _ = c.(congestion.SelfPacing)
	s.appLimited, _ = c.(congestion.AppLimitedAware)
	if s.selfPaced == nil {
		s.pacer = icc.NewRatePacer(maxDatagramSize)
	}
	return s
}

// start (re)starts the controller: on installation and after a path migration.
func (s *controllerSender) start(now monotime.Time, bytesInFlight protocol.ByteCount) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	if s.fallback != nil {
		s.fallback = icc.NewRenoSender(s.rttStats, s.maxDatagramSize, s.qlogger)
		return
	}
	if s.pacer != nil {
		s.pacer = icc.NewRatePacer(s.maxDatagramSize)
	}
	s.call(func() {
		if s.installing { // read once, guarded like every call of c
			if b, ok := s.c.(congestion.BypassExcluding); ok {
				s.excludesBypass = b.ExcludesBypass()
			}
		}
		s.c.Start(congestion.State{
			Now: now.ToTime(), RTT: s.rttStats, BytesInFlight: int(bytesInFlight), MaxDatagramSize: int(s.maxDatagramSize),
		})
	})
}

// call runs f on the controller, then checks its invariants; on a panic or a violation it falls back.
func (s *controllerSender) call(f func()) {
	if s.fallback != nil {
		return
	}
	ok := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		f()
		// A rate below one packet per minRateInterval is a unit error, not a
		// pacing decision: it would wedge the connection. (NewReno's own
		// minimum, two packets per smoothed RTT, stays above it for any RTT
		// below about two minutes.)
		rate := s.c.PacingRate()
		return s.c.Window() > 0 && rate >= float64(s.maxDatagramSize)/minRateInterval.Seconds() &&
			!math.IsNaN(rate) && !math.IsInf(rate, 0)
	}()
	if !ok {
		s.fallback = icc.NewRenoSender(s.rttStats, s.maxDatagramSize, s.qlogger)
		if !s.installing {
			s.connStats.CCFallbacks.Add(1)
		}
	}
}

// ErrControllerStart: the controller panicked or reported an invalid window or pacing rate when it started; it is
// not installed.
var ErrControllerStart = errors.New("congestion controller failed to start")

// startFresh starts a controller that is not installed yet and reports whether it started cleanly, without
// falling back or counting a fallback.
func (s *controllerSender) startFresh(now monotime.Time, bytesInFlight protocol.ByteCount) bool {
	s.installing = true
	defer func() { s.installing = false }()
	s.start(now, bytesInFlight)
	return s.fallback == nil
}

// failed reports whether the controller was replaced by NewReno.
func (s *controllerSender) failed() bool { return s.fallback != nil }

func (s *controllerSender) TimeUntilSend() monotime.Time {
	if s.fallback != nil {
		return s.fallback.TimeUntilSend()
	}
	var t monotime.Time
	s.call(func() {
		if s.selfPaced != nil {
			t = monotime.FromTime(s.selfPaced.TimeUntilSend())
			// A self-pacing controller that just found no budget yet names a deadline that has passed (or none)
			// would make the run loop spin (SendPacingLimited, then sending at once): minPacingWait later
			// instead, as quic-go's pacer waits. Patch 52: no deadline (zero) is "now" too, whatever the clock's
			// epoch (under synctest monotime is negative, and zero was after every check: the run loop spun).
			if !s.noBudgetAt.IsZero() && (t.IsZero() || !t.After(s.noBudgetAt)) {
				t = s.noBudgetAt.Add(minPacingWait)
			}
		} else {
			t = s.pacer.TimeUntilSend(s.c.PacingRate())
		}
	})
	if s.fallback != nil {
		return s.fallback.TimeUntilSend()
	}
	return t
}

func (s *controllerSender) HasPacingBudget(now monotime.Time) bool {
	if s.fallback != nil {
		return s.fallback.HasPacingBudget(now)
	}
	var ok bool
	s.call(func() {
		if s.selfPaced != nil {
			ok = s.selfPaced.HasPacingBudget(now.ToTime())
			s.noBudgetAt = 0
			if !ok {
				s.noBudgetAt = now
			}
		} else {
			ok = s.pacer.Budget(now, s.c.PacingRate()) >= s.maxDatagramSize
		}
	})
	if s.fallback != nil {
		return s.fallback.HasPacingBudget(now)
	}
	return ok
}

func (s *controllerSender) OnPacketSent(t monotime.Time, pn protocol.PacketNumber, size protocol.ByteCount, ackEliciting bool) {
	s.OnPacketSentInFlight(t, 0, pn, size, ackEliciting)
}

func (s *controllerSender) OnPacketSentInFlight(t monotime.Time, prior protocol.ByteCount, pn protocol.PacketNumber, size protocol.ByteCount, ackEliciting bool) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	if s.fallback != nil {
		s.fallback.OnPacketSent(t, pn, size, ackEliciting)
		return
	}
	s.call(func() {
		if s.pacer != nil {
			s.pacer.SentPacket(t, size, s.c.PacingRate())
		}
		s.c.OnPacketSent(congestion.SentPacket{
			Time: t.ToTime(), PacketNumber: int64(pn), Bytes: int(size), PriorInFlight: int(prior), AckEliciting: ackEliciting,
		})
	})
}

func (s *controllerSender) CanSend(inFlight protocol.ByteCount) bool {
	if s.fallback != nil {
		return s.fallback.CanSend(inFlight)
	}
	var ok bool
	s.call(func() { ok = s.c.CanSend(int(inFlight)) })
	if s.fallback != nil {
		return s.fallback.CanSend(inFlight)
	}
	return ok
}

func (s *controllerSender) GetCongestionWindow() protocol.ByteCount {
	if s.fallback != nil {
		return s.fallback.GetCongestionWindow()
	}
	var w int
	s.call(func() { w = s.c.Window() })
	if s.fallback != nil {
		return s.fallback.GetCongestionWindow()
	}
	return protocol.ByteCount(w)
}

func (s *controllerSender) MaybeExitSlowStart() {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	if s.fallback != nil {
		s.fallback.MaybeExitSlowStart()
		return
	}
	s.call(s.c.OnRTTUpdated)
}

func (s *controllerSender) OnPacketAcked(pn protocol.PacketNumber, priorInFlight protocol.ByteCount) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	if s.fallback != nil {
		s.fallback.OnPacketAcked(pn, priorInFlight)
		return
	}
	s.call(func() { s.c.OnPacketAcked(int64(pn), int(priorInFlight)) })
}

func (s *controllerSender) OnCongestionEvent(pn protocol.PacketNumber) { s.congestionEvent(pn, false) }

// onECNCongestion is OnCongestionEvent for an ECN CE increase.
func (s *controllerSender) onECNCongestion(pn protocol.PacketNumber) { s.congestionEvent(pn, true) }

func (s *controllerSender) congestionEvent(pn protocol.PacketNumber, ecn bool) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	if s.fallback != nil {
		s.fallback.OnCongestionEvent(pn)
		return
	}
	s.call(func() { s.c.OnCongestionEvent(int64(pn), ecn) })
}

func (s *controllerSender) OnCongestionEventEx(prior protocol.ByteCount, t monotime.Time, acked []icc.AckedPacketInfo, lost []icc.LostPacketInfo) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	if s.fallback != nil {
		return
	}
	e := congestion.AckEvent{Time: t.ToTime(), PriorInFlight: int(prior)}
	if len(acked) > 0 {
		e.Acked = make([]congestion.AckedPacket, len(acked))
		for i, p := range acked {
			e.Acked[i] = congestion.AckedPacket{PacketNumber: int64(p.PacketNumber), Bytes: int(p.BytesAcked)}
		}
	}
	if len(lost) > 0 {
		e.Lost = make([]congestion.LostPacket, len(lost))
		for i, p := range lost {
			e.Lost[i] = congestion.LostPacket{PacketNumber: int64(p.PacketNumber), Bytes: int(p.BytesLost), NoCongestion: p.NoCongestion, Abandoned: p.Abandoned}
		}
	}
	s.call(func() { s.c.OnAckEvent(e) })
}

func (s *controllerSender) OnSpuriousLoss(pn protocol.PacketNumber) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	if s.fallback != nil {
		s.fallback.OnSpuriousLoss(pn)
		return
	}
	s.call(func() { s.c.OnSpuriousLoss(int64(pn)) })
}

// onAppLimited forwards the send loop's app-limited signal (congestion.AppLimitedAware), guarded.
func (s *controllerSender) onAppLimited(bytesInFlight protocol.ByteCount) {
	if s.appLimited == nil || s.fallback != nil {
		return
	}
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	s.call(func() { s.appLimited.OnAppLimited(int(bytesInFlight)) })
}

func (s *controllerSender) onPTO(now monotime.Time) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	s.call(func() { s.c.OnPTO(now.ToTime()) })
}

func (s *controllerSender) SetMaxDatagramSize(size protocol.ByteCount) {
	s.noBudgetAt = 0 // an event: the last pacing check is stale
	s.maxDatagramSize = size
	if s.fallback != nil {
		s.fallback.SetMaxDatagramSize(size)
		return
	}
	if s.pacer != nil {
		s.pacer.SetMaxDatagramSize(size)
	}
	s.call(func() { s.c.SetMaxDatagramSize(int(size)) })
}

func (s *controllerSender) SetRTTStatsProvider(icc.RTTStatsProvider) {}
