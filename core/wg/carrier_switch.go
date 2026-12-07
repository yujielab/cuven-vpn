package wg

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Mid-session carrier switching (R17, make-before-break). Tunnel.SetCarrierPreference asks the supervisor to bring
// up a carrier of the wanted kind beside the current one on the same relay address and path, install it (the bind
// sends every WireGuard packet on it from that moment), and retire the old carrier only after retireDelay, so
// envelopes still in flight on it are received. WireGuard sits above the bind and never sees the swap: its
// endpoint, keys and sessions are unchanged, so inner flows keep their state. The relay pairs the two carrier
// connections through the session ID (takeover). TCP-TERM streams live on one carrier connection and reset on a
// switch (TCP-TERM.md).
//
// The choice is remembered per network (netpath.Hint.Key) in SessionCaches, and re-applied when the tunnel enters a
// network with a remembered choice. The 智能 decision engine (decide) chooses; this file only switches.

// CarrierKind is a carrier preference.
type CarrierKind int32

const (
	// CarrierKindAuto clears the preference: the supervisor returns to Config.Carriers' first carrier.
	CarrierKindAuto CarrierKind = iota
	// CarrierKindQUIC is the HTTPS/3 carrier (CarrierHTTPS3).
	CarrierKindQUIC
	// CarrierKindH2 is the HTTP/2-over-TLS carrier on TCP (CarrierTCP).
	CarrierKindH2
	// CarrierKindTCP names the TCP carrier. It is the same connection as CarrierKindH2 today (the TCP carrier
	// always frames with HTTP/2); it is kept as its own value so a later TCP framing can be told apart.
	CarrierKindTCP
)

// String returns "auto", "quic", "h2" or "tcp".
func (k CarrierKind) String() string {
	switch k {
	case CarrierKindQUIC:
		return "quic"
	case CarrierKindH2:
		return "h2"
	case CarrierKindTCP:
		return "tcp"
	default:
		return "auto"
	}
}

// ParseCarrierKind parses String's names; anything else is CarrierKindAuto and false.
func ParseCarrierKind(s string) (CarrierKind, bool) {
	switch s {
	case "quic", "https3", "h3":
		return CarrierKindQUIC, true
	case "h2":
		return CarrierKindH2, true
	case "tcp":
		return CarrierKindTCP, true
	case "auto", "":
		return CarrierKindAuto, true
	}
	return CarrierKindAuto, false
}

// carrier is the Carrier a kind runs on, CarrierNone for auto.
func (k CarrierKind) carrier() Carrier {
	switch k {
	case CarrierKindQUIC:
		return CarrierHTTPS3
	case CarrierKindH2, CarrierKindTCP:
		return CarrierTCP
	}
	return CarrierNone
}

// Switches (DESIGN19 R17; defaults are what we expect wins, the final measurement sets them).
var (
	// carrierSwitchMBB: a preference switch brings the new carrier up before the old one goes (make-before-break).
	// Off, the switch drops the current carrier first and reconnects with the wanted carrier first in the race.
	carrierSwitchMBB atomic.Bool
	// carrierSwitchRemember: per-network memory of the chosen carrier, re-applied on entering that network.
	carrierSwitchRemember atomic.Bool
	// carrierSwitchMinGap is the shortest time between two preference switches the supervisor carries out: the
	// relay suspends takeovers after 3 a minute (relay_hub.go). A request inside the gap waits for its end.
	carrierSwitchMinGap atomic.Int64
)

func init() {
	carrierSwitchMBB.Store(true)
	carrierSwitchRemember.Store(true)
	carrierSwitchMinGap.Store(int64(20 * time.Second))
}

// SetCarrierSwitchMakeBeforeBreak sets the make-before-break switch (default on).
func SetCarrierSwitchMakeBeforeBreak(on bool) { carrierSwitchMBB.Store(on) }

// SetCarrierSwitchRemember sets the per-network memory switch (default on).
func SetCarrierSwitchRemember(on bool) { carrierSwitchRemember.Store(on) }

// SetCarrierSwitchMinGap sets the shortest gap between two preference switches (default 20 s; 0 for none).
func SetCarrierSwitchMinGap(d time.Duration) { carrierSwitchMinGap.Store(int64(max(d, 0))) }

// ErrCarrierNotAllowed is returned for a preference whose carrier Config.Carriers does not allow.
var ErrCarrierNotAllowed = errors.New("Cuven carrier is not allowed by this profile")

// ErrCarrierSwitchSuperseded is returned to a waiting caller whose request a newer one replaced.
var ErrCarrierSwitchSuperseded = errors.New("Cuven carrier switch was superseded")

// CarrierChoice is the carrier combination remembered for one network.
type CarrierChoice struct {
	Kind CarrierKind
	// Endpoint is the relay address the carrier ran to when the choice was made.
	Endpoint netip.AddrPort
	At       time.Time
}

// maxCarrierChoices bounds the remembered networks; the oldest choice is forgotten first.
const maxCarrierChoices = 64

// carrierChoices is the per-network memory, kept in SessionCaches so it outlives one tunnel.
type carrierChoices struct {
	mu sync.Mutex
	m  map[string]CarrierChoice
}

func (c *carrierChoices) get(network string) (CarrierChoice, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	choice, ok := c.m[network]
	return choice, ok
}

func (c *carrierChoices) set(network string, choice CarrierChoice) {
	if network == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]CarrierChoice{}
	}
	if choice.Kind == CarrierKindAuto {
		delete(c.m, network)
		return
	}
	if _, ok := c.m[network]; !ok && len(c.m) >= maxCarrierChoices {
		var oldest string
		var at time.Time
		for k, v := range c.m {
			if oldest == "" || v.At.Before(at) {
				oldest, at = k, v.At
			}
		}
		delete(c.m, oldest)
	}
	c.m[network] = choice
}

func (c *carrierChoices) all() map[string]CarrierChoice {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]CarrierChoice, len(c.m))
	for k, v := range c.m {
		out[k] = v
	}
	return out
}

// CarrierChoice returns the carrier remembered for network (netpath.Hint.Key).
func (c *SessionCaches) CarrierChoice(network string) (CarrierChoice, bool) {
	return c.choices.get(network)
}

// RememberCarrierChoice records (CarrierKindAuto: forgets) the carrier for network, for example one restored from
// the app's storage or chosen by the decision engine before the tunnel reaches that network.
func (c *SessionCaches) RememberCarrierChoice(network string, choice CarrierChoice) {
	c.choices.set(network, choice)
}

// CarrierChoices returns every remembered choice, keyed by network, for the app to store.
func (c *SessionCaches) CarrierChoices() map[string]CarrierChoice { return c.choices.all() }

// carrierPrefRequest is one SetCarrierPreference call.
type carrierPrefRequest struct {
	kind     CarrierKind
	remember bool
	done     chan error // buffered, may be nil
}

// carrierPref is the manager's preference state.
type carrierPref struct {
	// pinned is the preferred Carrier (CarrierNone: Config.Carriers' first).
	pinned  atomic.Uint32
	mu      sync.Mutex
	pending *carrierPrefRequest
	ch      chan struct{}
	// switches counts preference switches carried out; failures those whose new carrier could not be reached.
	switches, failures atomic.Int64
	// lastAt is when the supervisor last carried out a switch (supervisor only).
	lastAt time.Time
	// gap fires when a request waiting on carrierSwitchMinGap may run (supervisor only).
	gap *time.Timer
}

func (p *carrierPref) pinnedCarrier() Carrier { return Carrier(p.pinned.Load()) }

// submit replaces any pending request with r.
func (p *carrierPref) submit(r *carrierPrefRequest) {
	p.mu.Lock()
	old := p.pending
	p.pending = r
	p.mu.Unlock()
	if old != nil && old.done != nil {
		old.done <- ErrCarrierSwitchSuperseded
	}
	post(p.ch)
}

func (p *carrierPref) take() *carrierPrefRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.pending
	p.pending = nil
	return r
}

func (r *carrierPrefRequest) finish(err error) {
	if r.done != nil {
		r.done <- err
	}
}

// requestPreference validates kind and queues it for the supervisor.
func (m *carrierManager) requestPreference(kind CarrierKind, remember bool, done chan error) error {
	if want := kind.carrier(); want != CarrierNone && !m.allowed[want] {
		return ErrCarrierNotAllowed
	}
	if m.isClosed() {
		return errNoCarrier
	}
	m.pref.submit(&carrierPrefRequest{kind: kind, remember: remember, done: done})
	return nil
}

// recallChoice queues the remembered choice of network h, if any, after a network change.
func (m *carrierManager) recallChoice(network string) {
	if !carrierSwitchRemember.Load() {
		return
	}
	if choice, ok := m.caches.choices.get(network); ok {
		_ = m.requestPreference(choice.Kind, false, nil)
	}
}

// handlePreference runs on the supervisor: it carries out the pending preference request.
func (m *carrierManager) handlePreference(ctx context.Context, s *supervisor) {
	if gap := time.Duration(carrierSwitchMinGap.Load()); gap > 0 && !m.pref.lastAt.IsZero() {
		if wait := gap - time.Since(m.pref.lastAt); wait > 0 {
			if m.pref.gap == nil {
				m.pref.gap = time.AfterFunc(wait, func() {
					post(m.pref.ch)
				})
			}
			return
		}
	}
	if m.pref.gap != nil {
		m.pref.gap.Stop()
		m.pref.gap = nil
	}
	r := m.pref.take()
	if r == nil {
		return
	}
	want := r.kind.carrier()
	m.pref.pinned.Store(uint32(want))
	hint := m.currentHint()
	if r.remember && carrierSwitchRemember.Load() {
		m.caches.choices.set(hint.Key(), CarrierChoice{Kind: r.kind, Endpoint: m.currentEndpoint(), At: time.Now()})
	}
	if want == CarrierNone {
		// Auto: the upgrade timer returns to Config.Carriers' first carrier on its own schedule.
		stopTimer(&s.upgradeTimer)
		s.upgradeBackoff = m.health.upgradeAfter
		r.finish(nil)
		return
	}
	ac := m.current.Load()
	if ac == nil {
		// Reconnecting: the race starts with the pinned carrier (connectPhaseOne).
		r.finish(nil)
		return
	}
	if ac.conn.kind() == want {
		r.finish(nil)
		return
	}
	m.pref.lastAt = time.Now()
	if !carrierSwitchMBB.Load() {
		// Break-before-make: drop the current carrier; recover races with the pinned one first.
		if m.current.CompareAndSwap(ac, nil) {
			m.retire(ac, 0)
		}
		m.pref.switches.Add(1)
		m.recover(ctx, s)
		r.finish(nil)
		return
	}
	next, err := m.tryCarrier(ctx, want, m.currentEndpoint(), hint)
	if err != nil {
		m.pref.failures.Add(1)
		if want == CarrierTCP && rejectedOrSilent(err) {
			m.caches.memory.setTCPUnsupported(time.Now(), true)
		}
		r.finish(err)
		return
	}
	if m.current.Load() != ac {
		// The carrier changed while the new one was dialing (a reconnect): install over whatever is there.
		if m.isClosed() {
			_ = next.conn.Close()
			r.finish(errNoCarrier)
			return
		}
	}
	m.install(next, swapPreference)
	m.pref.switches.Add(1)
	s.arbiter.record(time.Now(), remedyReturn, causeForced, hint.Key())
	m.upgraded(s, want, hint.Key())
	m.resetWindows(s)
	r.finish(nil)
}

// kindOf is the CarrierKind of a Carrier preference (CarrierNone: auto).
func kindOf(c Carrier) (CarrierKind, bool) {
	switch c {
	case CarrierNone:
		return CarrierKindAuto, true
	case CarrierHTTPS3:
		return CarrierKindQUIC, true
	case CarrierTCP:
		return CarrierKindH2, true
	}
	return CarrierKindAuto, false
}

// SetCarrierPreference makes kind the preferred carrier on every path until changed and moves the tunnel to it at
// once, make-before-break, remembering the choice for the current network. CarrierNone returns to the profile's own
// preference. It returns at once; the switch runs on the supervisor, and a failed switch leaves the current carrier
// installed (the upgrade backoff retries). A kind the profile does not allow is refused (ErrCarrierNotAllowed).
// The 智能 engine (core/mobile/smart.go) calls it.
func (t *Tunnel) SetCarrierPreference(kind Carrier) error {
	k, ok := kindOf(kind)
	if !ok {
		return ErrCarrierNotAllowed
	}
	return t.SetCarrierKind(k)
}

// SetCarrierKind is SetCarrierPreference by CarrierKind.
func (t *Tunnel) SetCarrierKind(kind CarrierKind) error {
	if t == nil || t.mgr == nil {
		return errNoCarrier
	}
	return t.mgr.requestPreference(kind, true, nil)
}

// SetCarrierPreferenceWait is SetCarrierKind that waits for the switch to finish or ctx to end. It returns the new
// carrier's connect error, or ErrCarrierSwitchSuperseded when a newer request replaced this one.
func (t *Tunnel) SetCarrierPreferenceWait(ctx context.Context, kind CarrierKind) error {
	if t == nil || t.mgr == nil {
		return errNoCarrier
	}
	done := make(chan error, 1)
	if err := t.mgr.requestPreference(kind, true, done); err != nil {
		return err
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-t.mgr.closing:
		return errNoCarrier
	}
}

// CarrierPreference returns the preferred carrier SetCarrierPreference set, CarrierNone when none.
func (t *Tunnel) CarrierPreference() Carrier {
	if t == nil || t.mgr == nil {
		return CarrierNone
	}
	return t.mgr.pref.pinnedCarrier()
}

// CarrierKindPreference is CarrierPreference as a CarrierKind.
func (t *Tunnel) CarrierKindPreference() CarrierKind {
	k, _ := kindOf(t.CarrierPreference())
	return k
}

// CarrierSwitches returns the preference switches carried out and those whose new carrier failed.
func (t *Tunnel) CarrierSwitches() (switches, failures int64) {
	if t.mgr == nil {
		return 0, 0
	}
	return t.mgr.pref.switches.Load(), t.mgr.pref.failures.Load()
}
