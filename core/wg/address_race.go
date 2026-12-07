package wg

import (
	"context"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// DESIGN19 REL-A (实验性, Config.AddressRace): a staggered race over the relay's addresses in the style of RFC 8305
// (Happy Eyeballs v2), client only. Without it connectAny tries the addresses one after another, so a dead first
// address costs a whole carrier timeout before the next is tried. With it phase 1 of connect (the carriers' TCP/TLS
// and QUIC handshakes, nothing authorized) is raced across the addresses: the next address starts addressRaceDelay
// after the previous one, or at once when the previous one fails; the first pending carrier wins and the others are
// cancelled or abandoned. Only the winner is authorized (phase 2). A loser never sends its request, so the relay
// never sees a second session of the tunnel that would take over the winner's lease. If phase 2 fails on the winner,
// a rejection included (a stale address now serving another site), the race runs again over the addresses left. The
// order keeps the address last used first and then alternates the address families (RFC 8305 §4), so an IPv6 path
// that silently drops does not delay IPv4.

// addressRaceOff is the process's opt-out of the address race, on by default in the Solomon push (lead 2026-12-07).
var addressRaceOff atomic.Bool

// EnableAddressRaceByDefault turns the default-on staggered address race on (the default) or off.
func EnableAddressRaceByDefault(on bool) { addressRaceOff.Store(!on) }

// addressRaceDelay is RFC 8305's recommended "Connection Attempt Delay".
const addressRaceDelay = 250 * time.Millisecond

// interleaveFamilies keeps candidates[0] first and then alternates IPv6 and IPv4, starting with the family that is
// not the first's, each family in its original order.
func interleaveFamilies(candidates []netip.AddrPort) []netip.AddrPort {
	if len(candidates) < 3 {
		return candidates
	}
	first := candidates[0]
	var same, other []netip.AddrPort
	for _, c := range candidates[1:] {
		if c.Addr().Is4() == first.Addr().Is4() {
			same = append(same, c)
		} else {
			other = append(other, c)
		}
	}
	out := []netip.AddrPort{first}
	for len(same) > 0 || len(other) > 0 {
		if len(other) > 0 {
			out = append(out, other[0])
			other = other[1:]
		}
		if len(same) > 0 {
			out = append(out, same[0])
			same = same[1:]
		}
	}
	return out
}

// connectRace is connectAny with the address race: phase 1 raced across candidates, phase 2 on the winner only, and
// the race again over the remaining addresses when phase 2 fails there.
func (m *carrierManager) connectRace(ctx context.Context, candidates []netip.AddrPort, hint netpath.Hint) (*activeCarrier, error) {
	remaining := slices.Clone(candidates)
	var lastErr error
	for len(remaining) > 0 {
		w, endpoint, err := raceAddresses(ctx, remaining, addressRaceDelay,
			func(ctx context.Context, endpoint netip.AddrPort) (*phaseOneWinner, error) {
				return m.connectPhaseOne(ctx, endpoint, hint)
			},
			func(w *phaseOneWinner) { w.pending.abandon() })
		if err != nil {
			// Phase 1 failed on every address left.
			return nil, err
		}
		ac, err := m.connectPhaseTwo(ctx, endpoint, hint, w)
		if err == nil {
			m.endpointsMu.Lock()
			m.endpoint = endpoint
			m.endpointsMu.Unlock()
			return ac, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
		remaining = slices.DeleteFunc(remaining, func(e netip.AddrPort) bool { return e == endpoint })
	}
	return nil, lastErr
}

type raceResult[T any] struct {
	endpoint netip.AddrPort
	value    T
	err      error
}

// raceAddresses runs dial against candidates in the staggered order and returns the first success and its address.
// A failure, whatever its kind, is that address's alone: the race goes on while any address is left or still
// dialing, and returns the last error only when every one failed. Successes that come in after the race was decided
// are passed to discard.
func raceAddresses[T any](ctx context.Context, candidates []netip.AddrPort, delay time.Duration,
	dial func(context.Context, netip.AddrPort) (T, error), discard func(T)) (T, netip.AddrPort, error) {
	var zero T
	order := interleaveFamilies(candidates)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan raceResult[T], len(order))
	started, finished := 0, 0
	start := func() {
		endpoint := order[started]
		started++
		go func() {
			defer crash.Guard("wg/address_race:107")
			v, err := dial(ctx, endpoint)
			results <- raceResult[T]{endpoint: endpoint, value: v, err: err}
		}()
	}
	// drain discards what still succeeds after the race was decided.
	drain := func() {
		pending := started - finished
		go func() {
			defer crash.Guard("wg/address_race:115")
			for range pending {
				if r := <-results; r.err == nil {
					discard(r.value)
				}
			}
		}()
	}
	start()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var lastErr error
	for {
		select {
		case <-ctx.Done():
			drain()
			return zero, netip.AddrPort{}, ctx.Err()
		case <-timer.C:
			if started < len(order) {
				start()
				timer.Reset(delay)
			}
		case r := <-results:
			finished++
			if r.err == nil {
				cancel()
				drain()
				return r.value, r.endpoint, nil
			}
			lastErr = r.err
			if started < len(order) {
				// A failed attempt starts the next one at once.
				start()
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(delay)
			} else if finished == started {
				return zero, netip.AddrPort{}, lastErr
			}
		}
	}
}
