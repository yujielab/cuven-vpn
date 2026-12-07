package mobile

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/startprior"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Start prior (DESIGN12 U4, 起步通道先验): off unless the app's owner-approved setting is on, in which case the tunnel
// extension keeps an opaque state string (six decayed counts per interface class, no names, addresses or times) in
// its own storage, passes it to CarrierPriorApply before StartWireGuard and records each session's outcome with
// Engine.CarrierPriorRecord after Stop. Without these calls nothing changes.

// presumptionLife is how long a presumption keeps a network on TCP (the wg core caps it at two minutes too).
const presumptionLife = 2 * time.Minute

// healthySession is how long a session must run on HTTPS/3 without falling back to count as healthy QUIC.
const healthySession = 5 * time.Minute

// pendingPrior is set by CarrierPriorApply and consumed by the next StartWireGuard on HTTPS/3.
var pendingPrior atomic.Bool

// CarrierPriorApply reads the stored state and reports whether the network class of the current path (the last
// NetworkChanged) presumes TCP; if so, the next StartWireGuard with HTTPS/3 starts its first network on TCP for two
// minutes, in 自动 only, and never records that as a TCP verdict. An empty or invalid state presumes nothing.
func CarrierPriorApply(state string) bool {
	quiet()
	st, err := startprior.Parse(state)
	if err != nil {
		pendingPrior.Store(false)
		return false
	}
	presume := st[startprior.ClassOf(int(currentHint().Type))].PresumeTCP()
	pendingPrior.Store(presume)
	return presume
}

// startPrior is an engine's record of the session the prior concerns.
type startPrior struct {
	mu      sync.Mutex
	set     bool
	network string
	class   string
	// outcomes is the session's caches, which report what the session found.
	outcomes outcomeReader
	at       time.Time
}

// outcomeReader is *wg.SessionCaches as the prior reads it.
type outcomeReader interface {
	NetworkOutcome(network string, since time.Time) string
}

// notePriorStart records the session's first network and applies a pending presumption to it.
func (e *Engine) notePriorStart(https3 bool, caches *wg.SessionCaches) {
	presume := pendingPrior.Swap(false)
	// U4 is 自动 only: 优先 TCP never runs QUIC first and 仅 HTTPS/3 never TCP, so neither teaches the counts.
	if !https3 || e.transportPreference() != transportAuto {
		return
	}
	hint := currentHint()
	p := &e.prior
	p.mu.Lock()
	p.set, p.network, p.class, p.outcomes, p.at = true, hint.Key(), startprior.ClassOf(int(hint.Type)), caches, time.Now()
	p.mu.Unlock()
	if presume {
		caches.PresumeTCP(hint.Key(), presumptionLife)
	}
}

// CarrierPriorRecord returns state with this engine's session counted under the class of the network it started on:
// a TCP A/B verdict or a QUIC failure found there during this session, else a loss suspicion of the throttle rule,
// else healthy QUIC for a session of at least five minutes that never fell back to TCP. Anything else (no WireGuard
// HTTPS/3 session in 自动, a short one) returns state unchanged; an invalid state starts again from empty counts.
// Call it after Stop.
func (e *Engine) CarrierPriorRecord(state string) string {
	quiet()
	st, err := startprior.Parse(state)
	if err != nil {
		st = startprior.State{}
	}
	p := &e.prior
	p.mu.Lock()
	set, network, class, outcomes, at := p.set, p.network, p.class, p.outcomes, p.at
	p.mu.Unlock()
	if !set {
		return st.String()
	}
	outcome := startprior.OutcomeNone
	switch outcomes.NetworkOutcome(network, at) {
	case "quicFailed":
		outcome = startprior.OutcomeQUICFailed
	case "tcpBetter":
		outcome = startprior.OutcomeTCPBetter
	case "tcpNoBetter":
		outcome = startprior.OutcomeTCPNoBetter
	default:
		e.mu.Lock()
		fallbacks, suspicions := e.final.counters.CarrierFallbacks, e.final.shadowSuspicions
		e.mu.Unlock()
		switch {
		case e.smart.movedToTCPSince(at):
			// 智能 found UDP policed here and moved to TCP: as strong as an A/B verdict.
			outcome = startprior.OutcomeTCPBetter
		case suspicions > 0:
			outcome = startprior.OutcomeSuspect
		case time.Since(at) >= healthySession && fallbacks == 0:
			outcome = startprior.OutcomeQUICHealthy
		}
	}
	st[class] = st[class].Observe(outcome)
	return st.String()
}
