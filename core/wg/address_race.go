package wg

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// DESIGN19 REL-A (实验性, Config.AddressRace): a staggered race over the relay's addresses in the style of RFC 8305
// (Happy Eyeballs v2), client only. Without it connectAny tries the addresses one after another, so a dead first
// address costs a whole carrier timeout before the next is tried. With it the next address starts addressRaceDelay
// after the previous one, or at once when the previous one fails; the first carrier authorized wins and the others
// are cancelled (any that still succeed are closed). A rejection ends the race at once, as before. The order keeps
// the address last used first and then alternates the address families (RFC 8305 §4), so an IPv6 path that silently
// drops does not delay IPv4.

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

type raceResult struct {
	endpoint netip.AddrPort
	ac       *activeCarrier
	err      error
}

// raceAddresses runs connect against candidates in the staggered order and returns the first authorized carrier
// and its address. dial is m.connect, replaced in tests.
func raceAddresses(ctx context.Context, candidates []netip.AddrPort, delay time.Duration,
	dial func(context.Context, netip.AddrPort) (*activeCarrier, error)) (*activeCarrier, netip.AddrPort, error) {
	order := interleaveFamilies(candidates)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan raceResult, len(order))
	started, finished := 0, 0
	start := func() {
		endpoint := order[started]
		started++
		go func() {
			ac, err := dial(ctx, endpoint)
			results <- raceResult{endpoint: endpoint, ac: ac, err: err}
		}()
	}
	// drain closes carriers that still succeed after the race was decided.
	drain := func() {
		pending := started - finished
		go func() {
			for range pending {
				if r := <-results; r.err == nil && r.ac != nil {
					_ = r.ac.conn.Close()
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
				return r.ac, r.endpoint, nil
			}
			lastErr = r.err
			if errors.Is(r.err, ErrRelayRejected) || ctx.Err() != nil {
				cancel()
				drain()
				return nil, netip.AddrPort{}, r.err
			}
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
				return nil, netip.AddrPort{}, lastErr
			}
		}
	}
}
