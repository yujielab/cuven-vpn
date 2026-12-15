package wg

import (
	"context"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// 备用服务器地址 (the IP-block cell; off by default, EnableAlternateRelays): a Solomon profile may carry alternate
// relay endpoints, the same relay identity and keys at other addresses (a second IP on the same server, or a second
// server that shares the key). They are kept apart from the primary endpoint's addresses and join a reconnect's race
// only when the primary looks IP-blocked:
//
//   - Detection. The primary's addresses got no answer on any carrier: every one of them failed phase 1 (QUIC and
//     TCP both silent or refused), or none of them won phase 1 within altSuspicion (max(800 ms, 10·SRTT), jittered
//     ±25 %). A protocol block (QUIC blocked, TCP open) is answered by TCP well inside that window, so the session
//     stays on the primary address and the stall watchdog and TCP fallback handle it as before.
//   - Bounded probing. The alternates are dialed in at most one race every altMinGap (jittered); in a race they are
//     staggered like any other address (addressRaceDelay), and at most maxAlternates of them exist. Between those
//     races they are not dialed at all, so a long outage costs no more than one alternate probe per window.
//   - The move. The winner of phase 1 is authorized as on any reconnect: the WireGuard session, its keys and the
//     tunnel's inner addresses are unchanged; only the outer address changes.
//   - No flapping, and the return. A session never leaves a working carrier for another address. The address in use
//     goes first in every later race, the primary's addresses right after it (addressRaceDelay later), and the other
//     alternates only behind the detection gate. So when the alternate in use fails and the primary answers again,
//     the session returns to the primary on that reconnect; a new start always begins on the primary.
//
// The raw UDP carrier has no phase-1 answer to watch (its phase 1 only opens a socket), so alternates are not used
// with it.

// alternatesOn is the process's switch, off by default.
var alternatesOn atomic.Bool

// EnableAlternateRelays turns 备用服务器地址 on or off for tunnels opened afterwards (off by default).
func EnableAlternateRelays(on bool) { alternatesOn.Store(on) }

// alternateBits asks the relay for its alternates (alt) while the switch is on.
func alternateBits() cuventransport.NegSet {
	if alternatesOn.Load() {
		return cuventransport.NegSetOf(cuventransport.NegAlt)
	}
	return 0
}

// LearnedAlternates returns the alternate relay addresses the relay sent inside the tunnel on the latest authorized
// carrier ("host:port", possibly none), and false before any carrier was authorized or with the switch off. The app
// stores the list with the saved server and gives it back before the next start (Config.AlternateEndpoints), so
// a device that has connected once can fail over even when it starts while the primary is blocked.
func (t *Tunnel) LearnedAlternates() ([]string, bool) {
	p := t.mgr.alt.learned.Load()
	if p == nil {
		return nil, false
	}
	out := make([]string, 0, len(*p))
	for _, a := range *p {
		out = append(out, a.String())
	}
	return out, true
}

const (
	// maxAlternates bounds Config.AlternateEndpoints.
	maxAlternates = 4
	// altSuspicionFloor and altSuspicionRTTs set the detection window: max(floor, RTTs·SRTT), jittered.
	altSuspicionFloor = 800 * time.Millisecond
	altSuspicionRTTs  = 10
	// altMinGap is the least time between two races that dial the alternates (jittered).
	altMinGap = 10 * time.Second
)

// errAlternateHeld is an alternate's result in a race that did not open the detection gate.
var errAlternateHeld = errors.New("alternate relay address not needed")

// parseAlternateEndpoints parses numeric "host:port" alternates, dropping anything non-numeric, zoned or malformed,
// keeping the order and at most maxAlternates distinct entries.
func parseAlternateEndpoints(specs []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, spec := range specs {
		host, port, err := net.SplitHostPort(spec)
		if err != nil {
			continue
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.Zone() != "" || !addr.IsValid() || addr.IsUnspecified() {
			continue
		}
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			continue
		}
		ap := netip.AddrPortFrom(addr.Unmap(), uint16(value))
		if !slices.Contains(out, ap) {
			out = append(out, ap)
		}
		if len(out) == maxAlternates {
			break
		}
	}
	return out
}

// alternateState is the carrier manager's 备用服务器地址 state.
type alternateState struct {
	// list is the alternates in use: the profile's (Config.AlternateEndpoints, what the app stored after an earlier
	// connect) until a carrier is authorized, then what the relay sent inside the tunnel (learn). Nil: none.
	list atomic.Pointer[[]netip.AddrPort]
	// learned is what the relay sent on the latest authorized carrier (nil before one: Tunnel.LearnedAlternates).
	learned atomic.Pointer[[]netip.AddrPort]
	// primaries are the primary endpoint's addresses at Open, which an alternate never repeats.
	primaries []netip.AddrPort
	mu        sync.Mutex
	// next is when the alternates may be dialed again (altMinGap after the last race that dialed them).
	next time.Time
	// probes and moves count alternate dials and sessions moved onto an alternate (tests and the lab).
	probes, moves atomic.Int64
	// primaryFailed: a carrier on a primary address failed for real since the last connect (notePrimaryFailure).
	primaryFailed atomic.Bool
	// dialHook, when set, sees each alternate dial as it starts (tests).
	dialHook func(netip.AddrPort)
}

// dialed counts an alternate dial.
func (s *alternateState) dialed(endpoint netip.AddrPort) {
	s.probes.Add(1)
	if s.dialHook != nil {
		s.dialHook(endpoint)
	}
}

// take reports whether this race may dial the alternates, and if so starts the next window.
func (s *alternateState) take(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Before(s.next) {
		return false
	}
	s.next = now.Add(jitter(altMinGap))
	return true
}

// addresses returns the alternates in use.
func (s *alternateState) addresses() []netip.AddrPort {
	if p := s.list.Load(); p != nil {
		return *p
	}
	return nil
}

// isAlternate reports whether endpoint is one of the alternates in use.
func (s *alternateState) isAlternate(endpoint netip.AddrPort) bool {
	return slices.Contains(s.addresses(), endpoint)
}

// set keeps list, without the primary's addresses and without an alternate whose loopback scope differs from the
// primary's (a relay or a profile can never send the client to its own host's services: security review L12).
func (s *alternateState) set(list []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range list {
		if slices.Contains(s.primaries, a) || slices.Contains(out, a) || len(out) == maxAlternates {
			continue
		}
		if len(s.primaries) > 0 && a.Addr().IsLoopback() != s.primaries[0].Addr().IsLoopback() {
			continue
		}
		out = append(out, a)
	}
	s.list.Store(&out)
	return out
}

// learn takes the alternates the relay sent inside the tunnel on an authorized carrier (security review M6): the
// relay granted alt and sent ae, or did not (none, the relay has no alternates now or is older). Either way it
// replaces the list in use, so this session fails over to them, and Tunnel.LearnedAlternates reports it for the app
// to store and give back on the next start.
func (m *carrierManager) learnAlternates(f cuventransport.RelayFeatures) {
	if !alternatesOn.Load() || !f.Present {
		return
	}
	var list []netip.AddrPort
	if f.Granted(cuventransport.NegAlt) {
		list = f.X.AlternateList()
	}
	kept := m.alt.set(list)
	m.alt.learned.Store(&kept)
}

// alternateCandidates returns the alternates not already among candidates that the path can reach.
func (m *carrierManager) alternateCandidates(hint netpath.Hint, candidates []netip.AddrPort) []netip.AddrPort {
	list := m.alt.addresses()
	if len(list) == 0 || m.allowed[CarrierUDP] {
		return nil
	}
	var out []netip.AddrPort
	for _, a := range list {
		if !slices.Contains(candidates, a) && m.endpointSupported(a, hint) {
			out = append(out, a)
		}
	}
	return out
}

// altSuspicion is the detection window: how long the primary's addresses may stay without a phase-1 winner before
// the alternates are dialed, once the primary has failed for real (altGate).
func (m *carrierManager) altSuspicion() time.Duration {
	return jitter(max(altSuspicionFloor, altSuspicionRTTs*time.Duration(m.lastSRTT.Load())))
}

// notePrimaryFailure records that a carrier on a primary address failed for real (the reconnect it starts is not a
// first connect, a network change or a planned move): the next race's suspicion window may then open the gate. A
// carrier on an alternate does not count.
func (m *carrierManager) notePrimaryFailure() {
	m.endpointsMu.Lock()
	endpoint := m.endpoint
	m.endpointsMu.Unlock()
	if !m.alt.isAlternate(endpoint) {
		m.alt.primaryFailed.Store(true)
	}
}

// altGate opens the alternates' dials in one race (security review M7):
//
//   - when every primary address has failed phase 1, or
//   - when the suspicion window passes, but only after a real failure on the primary: a carrier on it that failed
//     before this race (notePrimaryFailure) or a primary dial in this race that failed. A slow first connect, or a
//     slow race with nothing failed, never shows the alternates.
//
// Opening takes the probe window (alternateState.take); when the window is not free the alternates stay held in this
// race. A race the primary wins never opens the gate, so it takes no window. Once open, the alternates go one at a
// time in a random order (turn): the first at once, each next one a jittered altStagger after the one before, or at
// once when the one before failed. So the gate never sends a burst of handshakes to new addresses, and the order says
// nothing about the profile's list.
type altGate struct {
	open     chan struct{}
	once     sync.Once
	take     func() bool
	allowed  bool // set before open is closed
	mu       sync.Mutex
	pending  int   // primary addresses still dialing
	failed   bool  // a real failure on the primary (before or in this race)
	timed    bool  // the suspicion window passed
	firstErr error // the primary's first error, the race's result when the alternates were held
	// rank is each alternate's turn; turns[k] closes when turn k may dial.
	rank    map[netip.AddrPort]int
	turns   []chan struct{}
	turned  []sync.Once
	timer   *time.Timer // advances from a dial that has actually started
	stopped bool
}

// altStagger is the gap between two alternates' turns (jittered).
const altStagger = addressRaceDelay

func newAltGate(primaries int, alts []netip.AddrPort, failedBefore bool, take func() bool) *altGate {
	g := &altGate{open: make(chan struct{}), pending: primaries, failed: failedBefore, take: take,
		rank: make(map[netip.AddrPort]int, len(alts)), turns: make([]chan struct{}, len(alts)),
		turned: make([]sync.Once, len(alts))}
	for k, i := range mrand.Perm(len(alts)) {
		g.rank[alts[i]] = k
		g.turns[k] = make(chan struct{})
	}
	return g
}

func (g *altGate) openNow() {
	g.once.Do(func() {
		g.allowed = g.take()
		if g.allowed && len(g.turns) > 0 {
			g.release(0)
		}
		close(g.open)
	})
}

// release lets turn k dial.
func (g *altGate) release(k int) {
	if k < len(g.turns) {
		g.turned[k].Do(func() { close(g.turns[k]) })
	}
}

// stop disarms the last timer and prevents a late worker from arming another.
func (g *altGate) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopped = true
	if g.timer != nil {
		g.timer.Stop()
	}
}

// suspicionPassed is the timer path: it opens the gate only after a real failure on the primary.
func (g *altGate) suspicionPassed() {
	g.mu.Lock()
	g.timed = true
	open := g.failed
	g.mu.Unlock()
	if open {
		g.openNow()
	}
}

// primaryFailed records one primary address's phase-1 failure.
func (g *altGate) primaryFailed(err error) {
	g.mu.Lock()
	if g.firstErr == nil {
		g.firstErr = err
	}
	g.failed = true
	g.pending--
	open := g.pending <= 0 || g.timed
	g.mu.Unlock()
	if open {
		g.openNow()
	}
}

func (g *altGate) primaryErr() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.firstErr
}

// wait blocks until the gate opens and alternate's turn comes, and reports whether it may be dialed.
func (g *altGate) wait(ctx context.Context, alternate netip.AddrPort) bool {
	select {
	case <-g.open:
	case <-ctx.Done():
		return false
	}
	if !g.allowed || ctx.Err() != nil {
		return false
	}
	k, ok := g.rank[alternate]
	if !ok {
		return false
	}
	select {
	case <-g.turns[k]:
	case <-ctx.Done():
		return false
	}
	// raceAddresses staggers workers independently of the gate's order.
	// Measure the interval from this worker taking its turn. Timers armed
	// at open could all expire before the first worker even got here.
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped || ctx.Err() != nil {
		return false
	}
	if g.timer != nil {
		g.timer.Stop() // an earlier failure may have handed us the turn
	}
	if k+1 < len(g.turns) {
		g.timer = time.AfterFunc(jitter(altStagger), func() { g.release(k + 1) })
	}
	return true
}

// alternateFailed lets the next turn dial at once.
func (g *altGate) alternateFailed(alternate netip.AddrPort) {
	if k, ok := g.rank[alternate]; ok {
		g.release(k + 1)
	}
}

// connectAlternateRace is connectRace with the profile's alternates behind the detection gate: phase 1 raced across
// the primary candidates at once and the alternates once the gate opens, phase 2 on the winner, and the race again
// over the addresses left when phase 2 fails there.
func (m *carrierManager) connectAlternateRace(ctx context.Context, primary, alts []netip.AddrPort, hint netpath.Hint) (*activeCarrier, error) {
	primary, alts = slices.Clone(primary), slices.Clone(alts)
	var lastErr error
	for len(primary)+len(alts) > 0 {
		gate := newAltGate(len(primary), alts, m.alt.primaryFailed.Load(), func() bool { return m.alt.take(time.Now()) })
		defer gate.stop()
		if len(primary) == 0 {
			gate.openNow()
		} else {
			stop := time.AfterFunc(m.altSuspicion(), gate.suspicionPassed)
			defer stop.Stop()
		}
		// Start alternate workers in turn order so the first one doesn't
		// wait behind later turns. Family interleaving may still reorder
		// them, so the gate controls when each worker can actually dial.
		all := make([]netip.AddrPort, len(primary)+len(alts))
		copy(all, primary)
		for _, endpoint := range alts {
			all[len(primary)+gate.rank[endpoint]] = endpoint
		}
		w, endpoint, err := raceAddresses(ctx, all, addressRaceDelay,
			func(ctx context.Context, endpoint netip.AddrPort) (*phaseOneWinner, error) {
				if _, alternate := gate.rank[endpoint]; alternate {
					if !gate.wait(ctx, endpoint) {
						return nil, errAlternateHeld
					}
					m.alt.dialed(endpoint)
					w, err := m.connectPhaseOne(ctx, endpoint, hint)
					if err != nil {
						gate.alternateFailed(endpoint)
					}
					return w, err
				}
				w, err := m.connectPhaseOne(ctx, endpoint, hint)
				if err != nil {
					gate.primaryFailed(err)
				}
				return w, err
			},
			func(w *phaseOneWinner) { w.pending.abandon() })
		if err != nil {
			if errors.Is(err, errAlternateHeld) {
				if perr := gate.primaryErr(); perr != nil {
					err = perr
				}
			}
			if lastErr != nil && errors.Is(err, errAlternateHeld) {
				err = lastErr
			}
			return nil, err
		}
		ac, err := m.connectPhaseTwo(ctx, endpoint, hint, w)
		if err == nil {
			m.alt.primaryFailed.Store(false)
			m.endpointsMu.Lock()
			moved := m.endpoint != endpoint && m.alt.isAlternate(endpoint)
			m.endpoint = endpoint
			m.endpointsMu.Unlock()
			if moved {
				m.alt.moves.Add(1)
			}
			return ac, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
		primary = slices.DeleteFunc(primary, func(e netip.AddrPort) bool { return e == endpoint })
		alts = slices.DeleteFunc(alts, func(e netip.AddrPort) bool { return e == endpoint })
	}
	return nil, lastErr
}
