package wg

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

func TestInterleaveFamilies(t *testing.T) {
	ap := netip.MustParseAddrPort
	in := []netip.AddrPort{ap("[2001:db8::1]:443"), ap("[2001:db8::2]:443"), ap("[2001:db8::3]:443"),
		ap("192.0.2.1:443"), ap("192.0.2.2:443")}
	want := []netip.AddrPort{ap("[2001:db8::1]:443"), ap("192.0.2.1:443"), ap("[2001:db8::2]:443"),
		ap("192.0.2.2:443"), ap("[2001:db8::3]:443")}
	if got := interleaveFamilies(in); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

type closeCounter struct {
	carrierConn
	closed atomic.Int32
}

func (c *closeCounter) Close() error { c.closed.Add(1); return nil }

// TestRaceAddresses: the next address starts after the delay or at once on a failure; the first success wins and
// a late second success is closed; a rejection ends the race.
func TestRaceAddresses(t *testing.T) {
	a, b, c := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.2:443"),
		netip.MustParseAddrPort("192.0.2.3:443")
	type plan struct {
		after time.Duration
		err   error
	}
	run := func(plans map[netip.AddrPort]plan, delay time.Duration) (*activeCarrier, netip.AddrPort, error, map[netip.AddrPort]time.Duration, []*closeCounter) {
		var mu sync.Mutex
		started := map[netip.AddrPort]time.Duration{}
		var conns []*closeCounter
		begin := time.Now()
		ac, ep, err := raceAddresses(t.Context(), []netip.AddrPort{a, b, c}, delay,
			func(ctx context.Context, endpoint netip.AddrPort) (*activeCarrier, error) {
				mu.Lock()
				started[endpoint] = time.Since(begin)
				mu.Unlock()
				p := plans[endpoint]
				select {
				case <-time.After(p.after):
				case <-ctx.Done():
					if p.after < time.Hour {
						// It finishes anyway: a late success the race must close.
						time.Sleep(p.after)
						break
					}
					return nil, ctx.Err()
				}
				if p.err != nil {
					return nil, p.err
				}
				cc := &closeCounter{}
				mu.Lock()
				conns = append(conns, cc)
				mu.Unlock()
				return &activeCarrier{conn: cc}, nil
			})
		// Late finishers (cancelled ones sleep out their plan) report within this.
		time.Sleep(400 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		return ac, ep, err, maps(started), slices.Clone(conns)
	}
	dead := plan{after: 100 * time.Hour}
	// Healthy first address: the others never start.
	ac, ep, err, started, _ := run(map[netip.AddrPort]plan{a: {after: 20 * time.Millisecond}, b: dead, c: dead}, 250*time.Millisecond)
	if err != nil || ep != a || ac == nil || len(started) != 1 {
		t.Fatalf("healthy: %v %v, started %v", ep, err, started)
	}
	// Dead first address: the second starts after the delay and wins.
	_, ep, err, started, _ = run(map[netip.AddrPort]plan{a: dead, b: {after: 10 * time.Millisecond}, c: dead}, 100*time.Millisecond)
	if err != nil || ep != b || started[b] < 90*time.Millisecond || started[b] > 400*time.Millisecond {
		t.Fatalf("dead first: %v %v, started %v", ep, err, started)
	}
	// A fast failure starts the next one at once.
	_, ep, err, started, _ = run(map[netip.AddrPort]plan{a: {after: 5 * time.Millisecond, err: errors.New("refused")},
		b: {after: 10 * time.Millisecond}, c: dead}, time.Second)
	if err != nil || ep != b || started[b] > 200*time.Millisecond {
		t.Fatalf("fast failure: %v %v, started %v", ep, err, started)
	}
	// Two successes: the loser is closed.
	_, ep, err, _, conns := run(map[netip.AddrPort]plan{a: {after: 150 * time.Millisecond}, b: {after: 40 * time.Millisecond}, c: dead}, 50*time.Millisecond)
	if err != nil || ep != b || len(conns) != 2 {
		t.Fatalf("two successes: %v %v, %d conns", ep, err, len(conns))
	}
	closed := 0
	for _, cc := range conns {
		closed += int(cc.closed.Load())
	}
	if closed != 1 {
		t.Fatalf("%d carriers closed, want the loser only", closed)
	}
	// A rejection ends the race.
	_, _, err, _, _ = run(map[netip.AddrPort]plan{a: {after: 5 * time.Millisecond, err: ErrRelayRejected}, b: dead, c: dead}, time.Second)
	if !errors.Is(err, ErrRelayRejected) {
		t.Fatalf("rejection: %v", err)
	}
	// Every address fails: the last error.
	_, _, err, _, _ = run(map[netip.AddrPort]plan{a: {err: errors.New("x")}, b: {err: errors.New("y")}, c: {err: errors.New("z")}}, 10*time.Millisecond)
	if err == nil {
		t.Fatal("all failed but no error")
	}
}

func maps(m map[netip.AddrPort]time.Duration) map[netip.AddrPort]time.Duration {
	out := make(map[netip.AddrPort]time.Duration, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// TestAddressRaceDeadAddress is REL-A's lab cell on the real carrier race: the relay's first address is dead (QUIC
// and TCP black-holed), the second works. With the race the tunnel connects about addressRaceDelay later than to a
// healthy relay; without it, it waits for the dead address's carriers to give up first. On a healthy relay the race
// connects as fast as before and never dials the second address.
func TestAddressRaceDeadAddress(t *testing.T) {
	dead, live := netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("127.0.0.1:443")
	connect := func(race bool, first netip.AddrPort) (time.Duration, netip.AddrPort, int, error) {
		d := newFailoverDialers(t)
		m := failoverManager(t, d, failoverHealth())
		m.endpoints = []netip.AddrPort{first, live}
		if first == live {
			m.endpoints = []netip.AddrPort{live, dead}
		}
		m.endpoint = first
		m.addressRace = race
		var deadDials atomic.Int32
		wrap := func(inner func(context.Context, netip.AddrPort, netpath.Hint) (pendingCarrier, error)) func(context.Context, netip.AddrPort, netpath.Hint) (pendingCarrier, error) {
			return func(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error) {
				if endpoint == dead {
					deadDials.Add(1)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return inner(ctx, endpoint, hint)
			}
		}
		m.dial.quic, m.dial.tcp = wrap(m.dial.quic), wrap(m.dial.tcp)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		start := time.Now()
		_, err := m.connectAny(ctx, netpath.Hint{}, false)
		return time.Since(start), m.endpoint, int(deadDials.Load()), err
	}
	took, endpoint, _, err := connect(true, dead)
	if err != nil || endpoint != live || took > time.Second {
		t.Fatalf("race, dead first: %v to %v, %v", took, endpoint, err)
	}
	t.Logf("race, dead first address: connected in %v", took)
	seqTook, _, _, seqErr := connect(false, dead)
	t.Logf("sequential, dead first address: %v (%v)", seqTook, seqErr)
	if seqErr == nil && seqTook < took {
		t.Fatalf("sequential (%v) beat the race (%v) with a dead first address", seqTook, took)
	}
	healthy, endpoint, deadDials, err := connect(true, live)
	if err != nil || endpoint != live || deadDials != 0 || healthy > 500*time.Millisecond {
		t.Fatalf("race, healthy: %v to %v, dead dialed %d times, %v", healthy, endpoint, deadDials, err)
	}
	t.Logf("race, healthy relay: connected in %v without dialing the second address", healthy)
}
