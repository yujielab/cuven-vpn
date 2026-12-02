package resolver

import (
	"sync"
	"sync/atomic"
	"time"
)

// C8 应用自带加密 DNS 引导 (DESIGN13 §3.8, 实验性 「让应用的 DNS 也经过拦截」): while the core resolver serves and has
// proven it receives the system's DNS, connections of apps that bring their own encrypted DNS (DoT on port 853, known
// DoH hosts by name, HTTPDNS endpoints by name) are refused, so the app falls back to the system resolver and through
// it to the DNS layer. Steering refuses by name or port, never by address, and disarms itself whenever it might
// strand an app:
//
//   - armed only while the resolver serves, the authenticated probe passed this session, and system queries keep
//     arriving;
//   - every network change disarms it until the probe passes again;
//   - the valve: when no system query arrived for 30 s while at least 5 new flows started, the system is plainly not
//     using our resolver; steering disarms, reports the valve, and stays off for the session.
//
// It never refuses iCloud Private Relay (mask.icloud.com and its family), this session's own DoH host or the
// resolver itself; the shield's gate asks Refuse* and resets the connection when told to. The decision is pure and
// timer-free: time enters only with the events.

const (
	valveQuiet = 30 * time.Second
	valveFlows = 5
)

// SteerReason says why steering is not armed.
type SteerReason uint8

const (
	SteerArmed    SteerReason = iota
	SteerOff                  // the switch is off, or the resolver does not serve
	SteerUnproven             // the probe has not passed since the session or the last network change
	SteerValve                // the valve tripped: off for the session
)

// Steering is C8's decision. Its methods are safe for concurrent use.
type Steering struct {
	mu          sync.Mutex
	enabled     bool
	proven      bool
	tripped     bool
	lastQuery   time.Time
	quietFlows  int
	neverRefuse map[string]struct{}

	refusedPort, refusedName, valves atomic.Uint64
}

// privateRelay are the names of iCloud Private Relay, never refused (DESIGN13 §3.8).
var privateRelay = []string{"mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com", "mask-t.apple-dns.net"}

// NewSteering returns a disarmed steering decision. enabled is the 实验性 switch together with "the resolver
// serves"; own lists hosts never refused besides Private Relay (the session's DoH host, the module source).
func NewSteering(enabled bool, own ...string) *Steering {
	s := &Steering{enabled: enabled, neverRefuse: make(map[string]struct{})}
	for _, n := range append(append([]string(nil), privateRelay...), own...) {
		s.neverRefuse[n] = struct{}{}
	}
	return s
}

// NeverRefuse adds a host never refused (a DoH host this session uses: a spread preset, a discovered resolver).
func (s *Steering) NeverRefuse(host string) {
	s.mu.Lock()
	s.neverRefuse[host] = struct{}{}
	s.mu.Unlock()
}

// Disable turns steering off for the session (the resolver faulted or closed: its DNS can no longer be relied on).
func (s *Steering) Disable() {
	s.mu.Lock()
	s.enabled = false
	s.mu.Unlock()
}

// ProbePassed records that the authenticated DNS path probe passed (C6): the system's DNS reaches this resolver.
func (s *Steering) ProbePassed(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proven = true
	s.lastQuery, s.quietFlows = now, 0
}

// SystemQuery records a query from the system's resolver.
func (s *Steering) SystemQuery(now time.Time) {
	s.mu.Lock()
	s.lastQuery, s.quietFlows = now, 0
	s.mu.Unlock()
}

// NetworkChanged disarms until the probe passes again.
func (s *Steering) NetworkChanged() {
	s.mu.Lock()
	s.proven = false
	s.mu.Unlock()
}

// FlowStarted records a new flow of the device; it trips the valve when flows start while the system's queries have
// stopped.
func (s *Steering) FlowStarted(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.armedLocked() || now.Sub(s.lastQuery) < valveQuiet {
		return
	}
	s.quietFlows++
	if s.quietFlows >= valveFlows {
		s.tripped = true
		s.valves.Add(1)
	}
}

func (s *Steering) armedLocked() bool { return s.enabled && s.proven && !s.tripped }

// State returns whether steering is armed, and why not.
func (s *Steering) State() SteerReason {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.enabled:
		return SteerOff
	case s.tripped:
		return SteerValve
	case !s.proven:
		return SteerUnproven
	}
	return SteerArmed
}

// RefusePort reports whether a new flow to port is refused: DNS over TLS or QUIC on 853, while armed.
func (s *Steering) RefusePort(port uint16) bool {
	if port != 853 {
		return false
	}
	s.mu.Lock()
	armed := s.armedLocked()
	s.mu.Unlock()
	if armed {
		s.refusedPort.Add(1)
	}
	return armed
}

// RefuseName reports whether a new flow naming name (TLS SNI, QUIC, HTTP Host: lowercase, no trailing dot) is
// refused: listed reports whether name is a known DoH or HTTPDNS host (tracker-core's lists, ROADMAP16 decision 19).
// Names in the never-refuse set are never refused.
func (s *Steering) RefuseName(name []byte, listed func([]byte) bool) bool {
	s.mu.Lock()
	armed := s.armedLocked()
	_, never := s.neverRefuse[string(name)]
	s.mu.Unlock()
	if !armed || never || !listed(name) {
		return false
	}
	s.refusedName.Add(1)
	return true
}

// SteerStats are C8's counts.
type SteerStats struct {
	State                           SteerReason
	RefusedPort, RefusedName, Valve uint64
}

// Stats returns C8's counts.
func (s *Steering) Stats() SteerStats {
	return SteerStats{State: s.State(), RefusedPort: s.refusedPort.Load(), RefusedName: s.refusedName.Load(), Valve: s.valves.Load()}
}
