package wg

import (
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"sync/atomic"
	"time"
)

// DESIGN14 P6 (X7, 实验性, 强 first): realistic connection lifetimes. An hours-long single UDP/443 or TCP/443 flow is
// the clearest non-browser flow statistic, so the carrier connection is replaced, make-before-break, at lifetimes
// drawn from a distribution, preferably in an idle gap, and under sustained load at most once per minUnderLoad. The
// new connection is the same carrier kind on the same relay address with a new source port, new CIDs and a fresh
// handshake (resumed TLS where the session cache has a ticket); the relay's takeover (2 s overlap) moves the session.
//
// Rules: full pin and exporter authentication on every connection (connect does them); no persistent state; 高安全
// never changes carrier kind because of a rotation (the kind stays); no rotation while the HTTPS/3 carrier runs on its
// capsule fallback (ROADMAP16 §1.7); one carrier-change arbiter (WP-HOP) admits every rotation, so the relay's
// takeover damper (≤ 3 per minute) is never tripped and a hop and a rotation never share a minute. "Per-flow policers
// lose state" is not claimed.
//
// The lifetime distribution is a placeholder until X0's lab traces give the persona's: log-normal, median 8 min,
// σ 0.7, clamped to [2, 45] min.

// carrierRotation turns rotation on for tunnels started afterwards (WP-APP's 实验性功能 switch sets it; off).
var carrierRotation atomic.Bool

const (
	rotationMedian       = 8 * time.Minute
	rotationSigma        = 0.7
	rotationMin          = 2 * time.Minute
	rotationMax          = 45 * time.Minute
	rotationIdleGap      = 2 * time.Second // a gap this long in sending counts as idle
	rotationMinUnderLoad = 10 * time.Minute
	// rotationGrace is how long past its lifetime a connection waits for an idle gap before rotating under load.
	rotationGrace = 2 * time.Minute
)

// rotation is the supervisor's rotation state. Only the supervisor goroutine uses it.
type rotation struct {
	deadline time.Time // when the current connection's lifetime ends; zero: not scheduled
	last     time.Time // the last rotation
	rand     func() float64
}

// drawLifetime draws a lifetime from the placeholder distribution.
func drawLifetime(normal func() float64) time.Duration {
	d := time.Duration(float64(rotationMedian) * math.Exp(rotationSigma*normal()))
	return min(max(d, rotationMin), rotationMax)
}

// schedule starts the lifetime of a connection installed at now.
func (r *rotation) schedule(now time.Time) {
	normal := rand.NormFloat64
	if r.rand != nil {
		normal = r.rand
	}
	r.deadline = now.Add(drawLifetime(normal))
}

// due reports whether the connection should be rotated at now, given when it last sent (lastSend).
func (r *rotation) due(now, lastSend time.Time) bool {
	if r.deadline.IsZero() || now.Before(r.deadline) {
		return false
	}
	if now.Sub(lastSend) >= rotationIdleGap {
		return true // an idle gap: rotate now
	}
	// Under load: only after the grace period, and at most once per rotationMinUnderLoad.
	return now.Sub(r.deadline) >= rotationGrace && (r.last.IsZero() || now.Sub(r.last) >= rotationMinUnderLoad)
}

var errRotationSkipped = errors.New("rotation skipped")

// rotationBlocked reports why the current carrier must not be rotated now, or nil. Only the HTTPS/3 and TCP
// carriers rotate: they are the long single UDP/443 and TCP/443 flows P6 is about, and tryCarrier dials only those
// (a raw UDP carrier changes its source port by migration, remedySourcePort). A kind no longer allowed is never
// dialled again.
func (m *carrierManager) rotationBlocked(ac *activeCarrier) error {
	if ac == nil {
		return errRotationSkipped
	}
	if kind := ac.conn.kind(); (kind != CarrierHTTPS3 && kind != CarrierTCP) || !m.allowed[kind] {
		return errRotationSkipped
	}
	// The HTTPS/3 carrier on its capsule fallback holds stream windows; no rotation then (§1.7).
	if fallback, ok := ac.conn.(interface{ capsuleFallback() bool }); ok && fallback.capsuleFallback() {
		return errRotationSkipped
	}
	return nil
}

// rotate replaces the current carrier with a new connection of the same kind to the same relay address,
// make-before-break: the old one is retired (retireDelay) only after the new one is installed. A failed connect
// leaves the current carrier as it is.
func (m *carrierManager) rotate(ctx context.Context) error {
	ac := m.current.Load()
	if err := m.rotationBlocked(ac); err != nil {
		return err
	}
	kind := ac.conn.kind()
	next, err := m.tryCarrier(ctx, kind, m.currentEndpoint(), m.currentHint())
	if err != nil {
		return err
	}
	if m.current.Load() != ac || ctx.Err() != nil {
		// Something else replaced the carrier meanwhile, or a network change cancelled the rotation (the new
		// connection was dialled on the old path); keep the current one.
		_ = next.conn.Close()
		return errRotationSkipped
	}
	// swapUpgrade: a planned replacement that is neither a reconnect nor a fallback, so no counter moves.
	m.install(next, swapUpgrade)
	return nil
}

const (
	// rotationPoll is how often a connection past its lifetime looks for an idle gap.
	rotationPoll = time.Second
	// rotationRetry is the wait after the arbiter refused a rotation or a connect failed.
	rotationRetry = 30 * time.Second
)

// rotationState is the supervisor's rotation: on for a tunnel started while carrierRotation was set. Only the
// supervisor goroutine uses it.
type rotationState struct {
	on bool
	rotation
	// carrier is the connection the deadline belongs to; a new current connection starts a new lifetime.
	carrier *activeCarrier
	timer   *time.Timer
}

func newRotationState() rotationState { return rotationState{on: carrierRotation.Load()} }

func (r *rotationState) arm(d time.Duration) {
	if r.timer == nil {
		r.timer = time.NewTimer(d)
		return
	}
	r.timer.Reset(d)
}

// scheduleRotation starts a lifetime for each new current connection (an install for any reason: a rotation, a
// reconnect, an upgrade, a TCP A/B).
func (m *carrierManager) scheduleRotation(s *supervisor, ac *activeCarrier) {
	r := &s.rot
	if !r.on || ac == nil || ac == r.carrier {
		return
	}
	r.carrier = ac
	now := time.Now()
	r.schedule(now)
	r.arm(r.deadline.Sub(now))
}

// rotationDue handles the rotation timer: once the lifetime is over and rotation.due holds, it asks the arbiter
// (remedyRotate, causeRotation: the relay's takeover budget, never in a hop's minute), then rotates and records it.
// It waits while no path is usable (offline every connection looks idle), while a TCP A/B or an upgrade's probation
// runs, and while a change or remedy is within switchDwell, as the throttle remedies do. The rotation's connect is
// cancelled by a network change (raceCancel, as a reconnect's is).
func (m *carrierManager) rotationDue(ctx context.Context, s *supervisor) {
	r := &s.rot
	ac := m.current.Load()
	if ac == nil || ac != r.carrier {
		return // the loop schedules the new connection
	}
	now := time.Now()
	if !r.due(now, m.lastActivity()) {
		r.arm(max(rotationPoll, r.deadline.Sub(now)))
		return
	}
	t := &s.throttle
	if !m.pathUsable() || t.trial != nil || s.healthyTimer != nil || m.sinceChange(now) < m.health.switchDwell ||
		now.Sub(t.remedyAt) < m.health.switchDwell || m.rotationBlocked(ac) != nil {
		r.arm(rotationRetry)
		return
	}
	network := m.currentHint().Key()
	if !s.arbiter.admit(now, remedyRotate, causeRotation, network) {
		r.arm(rotationRetry)
		return
	}
	rotateCtx, cancel := context.WithCancel(ctx)
	m.raceCancel.Store(&cancel)
	err := m.rotate(rotateCtx)
	m.raceCancel.Store(nil)
	cancel()
	if err != nil {
		r.arm(rotationRetry)
		return
	}
	r.last = time.Now()
	s.arbiter.record(r.last, remedyRotate, causeRotation, network)
}
