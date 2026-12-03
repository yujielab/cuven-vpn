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
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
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
// a late second success is discarded; a rejection is that address's failure only.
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
			}, func(ac *activeCarrier) { _ = ac.conn.Close() })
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
	// R5's probe: a stale address that rejects quickly does not cancel a correct, slower one.
	_, ep, err, _, _ = run(map[netip.AddrPort]plan{a: {after: 300 * time.Millisecond}, b: {after: 50 * time.Millisecond, err: ErrRelayRejected}, c: dead}, 10*time.Millisecond)
	if err != nil || ep != a {
		t.Fatalf("fast rejection, slow success: %v %v", ep, err)
	}
	// Only when every address failed is the rejection returned.
	_, _, err, _, _ = run(map[netip.AddrPort]plan{a: {after: 5 * time.Millisecond, err: ErrRelayRejected}, b: {err: errors.New("y")}, c: {err: ErrRelayRejected}}, 10*time.Millisecond)
	if !errors.Is(err, ErrRelayRejected) {
		t.Fatalf("all failed: %v", err)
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

// TestIntegrationAddressRaceOneSession is R5's check of REL-A against a real relay reachable at two addresses (a
// host name with two A records), over HTTPS/3. The first address is slower (200 ms one way), the second faster
// (100 ms) and started addressRaceDelay later: the first finishes its handshake first, but its authorization would
// reach the relay after the second's. Only phase 1 is raced, so only one carrier is ever authorized: the tunnel stays
// up for more than 2·takeoverDelay (2 s) without a reconnect, and the relay holds one session.
func TestIntegrationAddressRaceOneSession(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{MaxPeers: 2}, cuventransport.HTTPS3Options{})
	port := env.endpoint.Port()
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: int(port)})
	if err != nil {
		t.Skipf("no second loopback address: %v", err)
	}
	fast := itestForward(t, second, env.quic.relay.AddrPort())
	env.quic.delay.Store(int64(200 * time.Millisecond))
	fast.delay.Store(int64(100 * time.Millisecond))

	restore := lookupNetIP
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
	}
	t.Cleanup(func() { lookupNetIP = restore })

	cfg := env.cfg
	cfg.Endpoint = net.JoinHostPort("relay.test", strconv.Itoa(int(port)))
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.AddressRace = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	// Past the takeover a late second authorization would have caused.
	time.Sleep(5 * time.Second)
	itestOpenUntilEnd(t, client)
	if counters := client.Counters(); counters.CarrierReconnects != 0 {
		t.Fatalf("%d carrier reconnects, want 0 (counters %+v)", counters.CarrierReconnects, counters)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	// MaxPeers 2: one more session fits only if the tunnel holds one.
	if !env.hasFreeSlot(ctx)() {
		t.Fatal("the relay holds two sessions: a racing loser was authorized")
	}
}

// countingPending counts phase 2 attempts per address.
type countingPending struct {
	pendingCarrier
	authorized *atomic.Int32
}

func (p countingPending) authorize(ctx context.Context) (carrierConn, *cuventransport.Codec, error) {
	p.authorized.Add(1)
	return p.pendingCarrier.authorize(ctx)
}

// TestAddressRaceRejectionFallsThrough is R5's probe on the real manager: a stale address that wins phase 1 quickly
// but is rejected in phase 2 (another site's 404) does not end the race; the correct, slower address connects. A
// racing loser is never authorized: each address sees at most one phase 2.
func TestAddressRaceRejectionFallsThrough(t *testing.T) {
	stale, live := netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("127.0.0.1:443")
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	m.endpoints = []netip.AddrPort{live, stale}
	m.endpoint = live
	m.addressRace = true
	authorized := map[netip.AddrPort]*atomic.Int32{stale: {}, live: {}}
	wrap := func(kind Carrier, inner func(context.Context, netip.AddrPort, netpath.Hint) (pendingCarrier, error)) func(context.Context, netip.AddrPort, netpath.Hint) (pendingCarrier, error) {
		return func(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error) {
			if endpoint == stale {
				return countingPending{failoverPending{carrier: newFailoverCarrier(t, kind, cuventransport.RelayFeatures{}), reject: true}, authorized[stale]}, nil
			}
			select {
			case <-time.After(addressRaceDelay + 300*time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			pending, err := inner(ctx, endpoint, hint)
			if err != nil {
				return nil, err
			}
			return countingPending{pending, authorized[live]}, nil
		}
	}
	m.dial.quic, m.dial.tcp = wrap(CarrierHTTPS3, m.dial.quic), wrap(CarrierTCP, m.dial.tcp)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ac, err := m.connectAny(ctx, netpath.Hint{}, false)
	if err != nil || ac == nil || m.endpoint != live {
		t.Fatalf("connected to %v: %v", m.endpoint, err)
	}
	if n := authorized[live].Load(); n != 1 {
		t.Fatalf("the live address was authorized %d times, want 1", n)
	}
	if n := authorized[stale].Load(); n < 1 || n > 2 {
		t.Fatalf("the stale address saw %d phase 2 attempts, want 1 or 2 (one per carrier)", n)
	}
}
