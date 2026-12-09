package wg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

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
	// list is the profile's alternates (immutable after Open).
	list []netip.AddrPort
	mu   sync.Mutex
	// next is when the alternates may be dialed again (altMinGap after the last race that dialed them).
	next time.Time
	// probes and moves count alternate dials and sessions moved onto an alternate (tests and the lab).
	probes, moves atomic.Int64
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

// isAlternate reports whether endpoint is one of the profile's alternates.
func (s *alternateState) isAlternate(endpoint netip.AddrPort) bool {
	return slices.Contains(s.list, endpoint)
}

// alternateCandidates returns the alternates not already among candidates that the path can reach.
func (m *carrierManager) alternateCandidates(hint netpath.Hint, candidates []netip.AddrPort) []netip.AddrPort {
	if len(m.alt.list) == 0 || m.allowed[CarrierUDP] {
		return nil
	}
	var out []netip.AddrPort
	for _, a := range m.alt.list {
		if !slices.Contains(candidates, a) && m.endpointSupported(a, hint) {
			out = append(out, a)
		}
	}
	return out
}

// altSuspicion is the detection window: how long the primary's addresses may stay without a phase-1 winner before
// the alternates are dialed.
func (m *carrierManager) altSuspicion() time.Duration {
	return jitter(max(altSuspicionFloor, altSuspicionRTTs*time.Duration(m.lastSRTT.Load())))
}

// altGate opens the alternates' dials in one race: when every primary address has failed phase 1, or when the
// suspicion window passes. Opening takes the probe window (alternateState.take); when the window is not free the
// alternates stay held in this race. A race the primary wins never opens the gate, so it takes no window.
type altGate struct {
	open     chan struct{}
	once     sync.Once
	take     func() bool
	allowed  bool // set before open is closed
	mu       sync.Mutex
	pending  int   // primary addresses still dialing
	firstErr error // the primary's first error, the race's result when the alternates were held
}

func newAltGate(primaries int, take func() bool) *altGate {
	return &altGate{open: make(chan struct{}), pending: primaries, take: take}
}

func (g *altGate) openNow() {
	g.once.Do(func() {
		g.allowed = g.take()
		close(g.open)
	})
}

// primaryFailed records one primary address's phase-1 failure.
func (g *altGate) primaryFailed(err error) {
	g.mu.Lock()
	if g.firstErr == nil {
		g.firstErr = err
	}
	g.pending--
	done := g.pending <= 0
	g.mu.Unlock()
	if done {
		g.openNow()
	}
}

func (g *altGate) primaryErr() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.firstErr
}

// wait blocks until the gate opens, and reports whether the alternate may be dialed.
func (g *altGate) wait(ctx context.Context) bool {
	select {
	case <-g.open:
		return g.allowed && ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

// connectAlternateRace is connectRace with the profile's alternates behind the detection gate: phase 1 raced across
// the primary candidates at once and the alternates once the gate opens, phase 2 on the winner, and the race again
// over the addresses left when phase 2 fails there.
func (m *carrierManager) connectAlternateRace(ctx context.Context, primary, alts []netip.AddrPort, hint netpath.Hint) (*activeCarrier, error) {
	primary, alts = slices.Clone(primary), slices.Clone(alts)
	var lastErr error
	for len(primary)+len(alts) > 0 {
		gate := newAltGate(len(primary), func() bool { return m.alt.take(time.Now()) })
		if len(primary) == 0 {
			gate.openNow()
		} else {
			stop := time.AfterFunc(m.altSuspicion(), gate.openNow)
			defer stop.Stop()
		}
		// Primary candidates keep their order; alternates go last. raceAddresses' family interleave keeps the first
		// address first; an alternate started early only waits at the gate.
		all := append(slices.Clone(primary), alts...)
		w, endpoint, err := raceAddresses(ctx, all, addressRaceDelay,
			func(ctx context.Context, endpoint netip.AddrPort) (*phaseOneWinner, error) {
				if slices.Contains(alts, endpoint) {
					if !gate.wait(ctx) {
						return nil, errAlternateHeld
					}
					m.alt.probes.Add(1)
					return m.connectPhaseOne(ctx, endpoint, hint)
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
