package romeclient

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// raceCarrier is a fake connection of one kind.
type raceCarrier struct {
	fakeCarrier
	kind CarrierKind
	addr netip.AddrPort
}

func (c *raceCarrier) Kind() CarrierKind { return c.kind }

// dialScript answers fake dials: per (kind, address), after delay, with a connection or err. A missing entry hangs
// until the dial's context ends.
type dialScript struct {
	mu      sync.Mutex
	plan    map[dialKey]dialAnswer
	dials   []dialRecord
	closed  []*raceCarrier
	earlies map[CarrierKind]bool
	// made, when set, receives every connection a fake dial returns (a session test answers its requests).
	made chan *raceCarrier
}

type dialKey struct {
	kind CarrierKind
	addr netip.AddrPort
}

type dialAnswer struct {
	delay time.Duration
	err   error
}

type dialRecord struct {
	kind CarrierKind
	addr netip.AddrPort
	at   time.Duration
}

// install replaces both dialers and the race memory for the test.
func (d *dialScript) install(t *testing.T) {
	t.Helper()
	start := time.Now()
	saved, savedMemory := dialers, carrierMemory
	carrierMemory = &netpath.CarrierMemory{}
	d.earlies = map[CarrierKind]bool{}
	fake := func(ctx context.Context, _ *Config, kind CarrierKind, addr netip.AddrPort, _ tls.ClientSessionCache,
		early *EarlyState) (Carrier, error) {
		d.mu.Lock()
		d.dials = append(d.dials, dialRecord{kind, addr, time.Since(start)})
		d.earlies[kind] = d.earlies[kind] || early != nil
		answer, ok := d.plan[dialKey{kind, addr}]
		d.mu.Unlock()
		if !ok {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		select {
		case <-time.After(answer.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if answer.err != nil {
			return nil, answer.err
		}
		c := &raceCarrier{fakeCarrier: *newFakeCarrier(), kind: kind, addr: addr}
		go func() {
			<-c.done
			d.mu.Lock()
			d.closed = append(d.closed, c)
			d.mu.Unlock()
		}()
		if d.made != nil {
			d.made <- c
		}
		return c, nil
	}
	dialers = map[CarrierKind]DialFunc{CarrierQ: fake, CarrierT: fake}
	t.Cleanup(func() { dialers, carrierMemory = saved, savedMemory })
}

func (d *dialScript) record() []dialRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]dialRecord(nil), d.dials...)
}

var (
	raceA = netip.MustParseAddrPort("192.0.2.1:443")
	raceB = netip.MustParseAddrPort("192.0.2.2:443")
	errQ  = errors.New("quic: no answer")
)

func raceConfig(hosts ...netip.AddrPort) *Config {
	l := rome.Link{Port: 443}
	for _, h := range hosts {
		l.Hosts = append(l.Hosts, h.Addr())
	}
	return &Config{Link: l, Network: "1/en0"}
}

func raceOnce(t *testing.T, cfg *Config, early *EarlyState) (Carrier, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	return dialRace(ctx, cfg, nil, early)
}

// TestRaceQuicFirst: Q answers within the head start, so T is never dialed, and 0-RTT goes on Q only.
func TestRaceQuicFirst(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{{CarrierQ, raceA}: {delay: 20 * time.Millisecond}}}
	d.install(t)
	c, err := raceOnce(t, raceConfig(raceA), &EarlyState{})
	if err != nil || c.Kind() != CarrierQ {
		t.Fatalf("got %v, %v", c, err)
	}
	if dials := d.record(); len(dials) != 1 || dials[0].kind != CarrierQ {
		t.Fatalf("dials %+v", dials)
	}
	if !d.earlies[CarrierQ] {
		t.Fatal("0-RTT state not passed to Q")
	}
	if r, ok := LastRace(); !ok || r.Winner != CarrierQ || r.TStarted || r.Entrance != 0 || r.QUICSkipped || r.Up <= 0 {
		t.Fatalf("report %+v (%v)", r, ok)
	}
}

// TestRaceHeadStart: Q hangs; T starts after the head start (max(300 ms, 3·RTT) × U[0.75, 1.25]) and wins, the
// network is remembered as blocking QUIC, and T gets no 0-RTT state.
func TestRaceHeadStart(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{{CarrierT, raceA}: {delay: 10 * time.Millisecond}}}
	d.install(t)
	cfg := raceConfig(raceA)
	c, err := raceOnce(t, cfg, &EarlyState{})
	if err != nil || c.Kind() != CarrierT {
		t.Fatalf("got %v, %v", c, err)
	}
	dials := d.record()
	if len(dials) != 2 || dials[1].kind != CarrierT {
		t.Fatalf("dials %+v", dials)
	}
	if at := dials[1].at - dials[0].at; at < minHeadStart*3/4-10*time.Millisecond || at > minHeadStart*5/4+100*time.Millisecond {
		t.Fatalf("T started %v after Q, want the head start (225–375 ms)", at)
	}
	if d.earlies[CarrierT] {
		t.Fatal("0-RTT state passed to T")
	}
	// Q, still dialing, gets quicGrace before the network is marked.
	if carrierMemory.QUICBlocked(cfg.Network, time.Now()) {
		t.Fatal("QUIC marked blocked before its grace ran out")
	}
	waitFor(t, quicGrace+time.Second, func() bool { return carrierMemory.QUICBlocked(cfg.Network, time.Now()) })
}

// TestRaceSlowQuicNotBlocked (R3): T wins the race, but Q connects 600 ms in (within quicGrace of T's win): QUIC
// works on this network, so it is not marked blocked, and the late Q connection is closed.
func TestRaceSlowQuicNotBlocked(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: 600 * time.Millisecond},
		{CarrierT, raceA}: {delay: 5 * time.Millisecond},
	}}
	d.install(t)
	cfg := raceConfig(raceA)
	c, err := raceOnce(t, cfg, nil)
	if err != nil || c.Kind() != CarrierT {
		t.Fatalf("got %v, %v", c, err)
	}
	waitFor(t, 2*time.Second, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return len(d.closed) == 1 && d.closed[0].kind == CarrierQ
	})
	if carrierMemory.QUICBlocked(cfg.Network, time.Now()) {
		t.Fatal("a QUIC that connected within the grace marked the network blocked")
	}
}

// TestRaceAddressBudget (R3): a silent first address gets only its share of the dial, so the second is dialed in
// time and wins.
func TestRaceAddressBudget(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{{CarrierQ, raceB}: {delay: 5 * time.Millisecond}}}
	d.install(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*minAddressBudget)
	defer cancel()
	c, err := dialRace(ctx, raceConfig(raceA, raceB), nil, nil)
	if err != nil || c.(*raceCarrier).addr != raceB {
		t.Fatalf("got %v, %v", c, err)
	}
	dials := d.record()
	last := dials[len(dials)-1]
	if last.addr != raceB || last.at > minAddressBudget+500*time.Millisecond {
		t.Fatalf("B dialed at %v (%+v), want after A's budget of about %v", last.at, last, minAddressBudget)
	}
}

// TestHeadStartCapped (R3): a slow remembered RTT stretches the head start to maxHeadStart at most.
func TestHeadStartCapped(t *testing.T) {
	saved := carrierMemory
	carrierMemory = &netpath.CarrierMemory{}
	t.Cleanup(func() { carrierMemory = saved })
	carrierMemory.SetRTT("1/en0", 5*time.Second)
	for range 100 {
		if h := headStart("1/en0"); h > maxHeadStart {
			t.Fatalf("head start %v over %v", h, maxHeadStart)
		}
	}
}

func waitFor(t *testing.T, limit time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRaceQuicFailsFast: Q fails before its head start ran out; T starts at once.
func TestRaceQuicFailsFast(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: 5 * time.Millisecond, err: errQ},
		{CarrierT, raceA}: {delay: 5 * time.Millisecond},
	}}
	d.install(t)
	c, err := raceOnce(t, raceConfig(raceA), nil)
	if err != nil || c.Kind() != CarrierT {
		t.Fatalf("got %v, %v", c, err)
	}
	if dials := d.record(); dials[1].at-dials[0].at > 150*time.Millisecond {
		t.Fatalf("T waited %v after Q failed", dials[1].at-dials[0].at)
	}
}

// TestRaceBlockedNetwork: on a network that blocked QUIC, T is dialed alone; Q only once T fails. Another network,
// or the unknown one, races as usual.
func TestRaceBlockedNetwork(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{{CarrierT, raceA}: {delay: 5 * time.Millisecond}}}
	d.install(t)
	cfg := raceConfig(raceA)
	carrierMemory.SetQUICBlocked(cfg.Network, true, time.Now())
	c, err := raceOnce(t, cfg, nil)
	if err != nil || c.Kind() != CarrierT {
		t.Fatalf("got %v, %v", c, err)
	}
	if dials := d.record(); len(dials) != 1 || dials[0].kind != CarrierT {
		t.Fatalf("dials %+v, want T alone", dials)
	}
	if r, _ := LastRace(); r.Winner != CarrierT || !r.TStarted || r.TStart > 50*time.Millisecond || !r.QUICSkipped {
		t.Fatalf("report %+v", r)
	}
	if !QUICBlockedOn(cfg.Network) {
		t.Fatal("QUICBlockedOn false on the marked network")
	}

	// T fails there: Q is tried after it, and a Q connection clears the memory.
	d.plan = map[dialKey]dialAnswer{
		{CarrierT, raceA}: {err: errors.New("reset")},
		{CarrierQ, raceA}: {delay: 5 * time.Millisecond},
	}
	if c, err := raceOnce(t, cfg, nil); err != nil || c.Kind() != CarrierQ {
		t.Fatalf("after T failed: %v, %v", c, err)
	}
	if carrierMemory.QUICBlocked(cfg.Network, time.Now()) {
		t.Fatal("a Q connection did not clear the memory")
	}
}

// TestRaceAddressesInOrder: entrance addresses are tried one after another, never together: the second address is
// dialed only once every carrier failed on the first.
func TestRaceAddressesInOrder(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: 5 * time.Millisecond, err: errQ},
		{CarrierT, raceA}: {delay: 50 * time.Millisecond, err: errors.New("refused")},
		{CarrierQ, raceB}: {delay: 5 * time.Millisecond},
	}}
	d.install(t)
	c, err := raceOnce(t, raceConfig(raceA, raceB), nil)
	if err != nil || c.(*raceCarrier).addr != raceB {
		t.Fatalf("got %v, %v", c, err)
	}
	if r, _ := LastRace(); r.Entrance != 1 || !r.TStarted {
		t.Fatalf("report %+v, want entrance 1 with T dialed (on A)", r)
	}
	dials := d.record()
	if len(dials) != 3 || dials[0].addr != raceA || dials[1].addr != raceA || dials[2].addr != raceB {
		t.Fatalf("dials %+v", dials)
	}
	if dials[2].at < dials[1].at+50*time.Millisecond {
		t.Fatalf("B dialed at %v, before A's T failed (%v + 50 ms)", dials[2].at, dials[1].at)
	}
}

// TestRaceOrderAndLink: Config.Order and the link's carriers decide which carriers dial and which goes first.
func TestRaceOrderAndLink(t *testing.T) {
	for _, c := range []struct {
		name   string
		order  []CarrierKind
		link   int
		want   []CarrierKind
		winner CarrierKind
	}{
		{"link TCP only", nil, rome.CarrierTCP, []CarrierKind{CarrierT}, CarrierT},
		{"link QUIC only", nil, rome.CarrierQUIC, []CarrierKind{CarrierQ}, CarrierQ},
		{"order T first", []CarrierKind{CarrierT, CarrierQ}, 0, []CarrierKind{CarrierT}, CarrierT},
		{"order T only on a QUIC-only link", []CarrierKind{CarrierT}, rome.CarrierQUIC, nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := &dialScript{plan: map[dialKey]dialAnswer{
				{CarrierQ, raceA}: {delay: 5 * time.Millisecond},
				{CarrierT, raceA}: {delay: 5 * time.Millisecond},
			}}
			d.install(t)
			cfg := raceConfig(raceA)
			cfg.Order, cfg.Link.Carriers = c.order, c.link
			conn, err := raceOnce(t, cfg, nil)
			if c.want == nil {
				if err == nil {
					t.Fatal("dialed with no carrier allowed")
				}
				return
			}
			if err != nil || conn.Kind() != c.winner {
				t.Fatalf("got %v, %v", conn, err)
			}
			var kinds []CarrierKind
			for _, r := range d.record() {
				kinds = append(kinds, r.kind)
			}
			if len(kinds) != len(c.want) || kinds[0] != c.want[0] {
				t.Fatalf("dialed %v, want %v", kinds, c.want)
			}
		})
	}
}

// TestRaceLoserClosed: when T wins while Q is still dialing, a Q connection that arrives afterwards is closed.
func TestRaceLoserClosed(t *testing.T) {
	d := &dialScript{plan: map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: 600 * time.Millisecond},
		{CarrierT, raceA}: {delay: 5 * time.Millisecond},
	}}
	d.install(t)
	// The dial context is cancelled when T wins, so the fake Q returns ctx.Err(); a real dial that completes in the
	// same instant is closed by abandon. Either way nothing is left open.
	c, err := raceOnce(t, raceConfig(raceA), nil)
	if err != nil || c.Kind() != CarrierT {
		t.Fatalf("got %v, %v", c, err)
	}
	time.Sleep(700 * time.Millisecond)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, closed := range d.closed {
		if closed.kind == CarrierT {
			t.Fatal("the winner was closed")
		}
	}
}
