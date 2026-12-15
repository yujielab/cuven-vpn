package romeclient

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// coldRig is a session whose carriers come from the real race over fake dialers (dialScript): Start runs the race
// to raceA, and the test answers the session requests on the connections the dials return.
type coldRig struct {
	d *dialScript
	s *Session
}

func newColdRig(t *testing.T, plan map[dialKey]dialAnswer) *coldRig {
	t.Helper()
	exp.Set("recover-return-q=100")
	t.Cleanup(func() { exp.Set("") })
	d := &dialScript{plan: plan, made: make(chan *raceCarrier, 16)}
	d.install(t)
	link, _ := testLink(t)
	link.Hosts, link.Port = []netip.Addr{raceA.Addr()}, raceA.Port()
	r := &coldRig{d: d, s: New(Config{Link: link, Network: "1/en0", Tickets: &recordingTickets{}})}
	t.Cleanup(func() { r.s.Close() })
	return r
}

// next answers 200 to the session request on the next connection of kind the dials return, closing none: it
// returns that connection. Connections of the other kind that arrive first are skipped (the race closes a loser).
func (r *coldRig) next(t *testing.T, kind CarrierKind) *raceCarrier {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case c := <-r.d.made:
			if c.kind != kind {
				continue
			}
			select {
			case ctrl := <-c.opened:
				answer(ctrl, http.StatusOK)
				return c
			case <-c.done: // the race's loser, closed without a request
				continue
			case <-deadline:
				t.Fatalf("no session request on the %v connection", kind)
			}
		case <-deadline:
			t.Fatalf("no %v connection", kind)
		}
	}
}

func (r *coldRig) waitCarrier(t *testing.T, want CarrierKind) {
	t.Helper()
	waitFor(t, 10*time.Second, func() bool { return r.s.Stats().Carrier == want })
}

func (r *coldRig) kinds() []CarrierKind {
	var ks []CarrierKind
	for _, d := range r.d.record() {
		ks = append(ks, d.kind)
	}
	return ks
}

// A cold start that carrier T wins while QUIC works (the Q handshake lost a datagram and connected within the
// race's grace) does not stay on T: the losing Q's handshake is the proof, and the session moves to Q although Q
// never carried it (qSeen is false). T's connection is closed, as when the server sends GOAWAY 3. With
// cold-keep-q=off the race closes its losing Q and the return dials Q again (the behaviour before the connection
// was kept).
func TestColdStartTWinsQProvenReturnsToQ(t *testing.T) {
	r := newColdRig(t, map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: 700 * time.Millisecond}, // after T's head start (at most 375 ms) and connect
		{CarrierT, raceA}: {delay: 5 * time.Millisecond},
	})
	exp.Set("recover-return-q=100,cold-keep-q=off")
	started := make(chan error, 1)
	go func() { started <- r.s.Start(context.Background()) }()
	tc := r.next(t, CarrierT)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	r.waitCarrier(t, CarrierT)
	if r.s.qSeen.Load() {
		t.Fatal("qSeen is set although T carried the session from its start")
	}
	r.next(t, CarrierQ) // the return try's connection (the race's losing Q is closed without a request)
	r.waitCarrier(t, CarrierQ)
	select {
	case <-tc.done:
	case <-time.After(2 * time.Second):
		t.Fatal("T's connection was left open after the session moved to Q")
	}
	if ks := r.kinds(); !slices.Equal(ks, []CarrierKind{CarrierQ, CarrierT, CarrierQ}) {
		t.Fatalf("dials %v, want the race's two and one return try on Q", ks)
	}
}

// QUIC blocked: the Q dial stays silent through the grace, the network is marked, and the session stays on T
// without a single return try. A second session on the marked network dials T alone and does not try either.
func TestColdStartQUICBlockedStaysOnT(t *testing.T) {
	plan := map[dialKey]dialAnswer{{CarrierT, raceA}: {delay: 5 * time.Millisecond}} // Q: no answer
	r := newColdRig(t, plan)
	go func() { _ = r.s.Start(context.Background()) }()
	r.next(t, CarrierT)
	r.waitCarrier(t, CarrierT)
	waitFor(t, quicGrace+2*time.Second, func() bool { return carrierMemory.QUICBlocked("1/en0", time.Now()) })
	time.Sleep(600 * time.Millisecond) // six times the first try's wait
	if ks := r.kinds(); !slices.Equal(ks, []CarrierKind{CarrierQ, CarrierT}) || r.s.Stats().Carrier != CarrierT {
		t.Fatalf("dials %v, carrier %v: want the race's two dials and T", ks, r.s.Stats().Carrier)
	}

	link, _ := testLink(t)
	link.Hosts, link.Port = []netip.Addr{raceA.Addr()}, raceA.Port()
	s2 := New(Config{Link: link, Network: "1/en0", Tickets: &recordingTickets{}})
	defer s2.Close()
	before := len(r.d.record())
	go func() { _ = s2.Start(context.Background()) }()
	r.next(t, CarrierT)
	waitFor(t, 10*time.Second, func() bool { return s2.Stats().Carrier == CarrierT })
	time.Sleep(600 * time.Millisecond)
	ks := r.kinds()[before:]
	if !slices.Equal(ks, []CarrierKind{CarrierT}) {
		t.Fatalf("on a network marked as blocking QUIC the session dialed %v, want T alone and no tries", ks)
	}
}

// One lost Initial costs quic-go's first probe timeout: a Q handshake that completes just inside
// 300 ms + 1.5 × the remembered round trip wins every time, and T is never dialed. (The head start used to be as
// short as 225 ms, whatever the round trip.)
func TestRaceOneLostInitialNoFallback(t *testing.T) {
	const rtt = 80 * time.Millisecond
	floor := quicInitialPTO + rtt*3/2
	d := &dialScript{plan: map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: floor - 30*time.Millisecond},
		{CarrierT, raceA}: {delay: time.Millisecond},
	}}
	d.install(t)
	carrierMemory.SetRTT("1/en0", rtt)
	for range 1000 {
		if h := headStart("1/en0"); h < floor || h > maxHeadStart {
			t.Fatalf("head start %v, want at least %v (one lost Initial) and at most %v", h, floor, maxHeadStart)
		}
	}
	for i := range 6 {
		c, err := raceOnce(t, raceConfig(raceA), nil)
		if err != nil || c.Kind() != CarrierQ {
			t.Fatalf("race %d: got %v, %v: want Q", i, c, err)
		}
		_ = c.Close()
	}
	for _, rec := range d.record() {
		if rec.kind == CarrierT {
			t.Fatalf("T was dialed %v into a race whose Q completed inside one lost Initial's repair", rec.at)
		}
	}
	// An unknown round trip still gets the probe timeout itself.
	carrierMemory = &netpath.CarrierMemory{}
	for range 1000 {
		if h := headStart("1/en0"); h < quicInitialPTO {
			t.Fatalf("head start %v under the first probe timeout", h)
		}
	}
}

// unheardQ is an early carrier Q whose server never answers.
type unheardQ struct{ earlyQ }

func (unheardQ) Heard() <-chan struct{} { return nil }

// A 0-RTT flight on Q that goes unheard gives way to T, as before; the session then tries Q again and moves back
// when it attaches: silence on one flight is a lost flight as often as a blocked network.
func TestUnheardEarlyQThenBackToQ(t *testing.T) {
	exp.Set("recover-return-q=100")
	t.Cleanup(func() { exp.Set("") })
	savedMemory := carrierMemory
	carrierMemory = &netpath.CarrierMemory{}
	t.Cleanup(func() { carrierMemory = savedMemory })
	link, _ := testLink(t)
	early := unheardQ{earlyQ{&earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}}}
	tc, q2 := newFakeCarrier(), newFakeCarrier()
	plan := []Carrier{early, tc, fakeQ{q2}}
	var orders [][]CarrierKind
	saved := dialRace
	dialRace = func(_ context.Context, cfg *Config, _ tls.ClientSessionCache, _ *EarlyState) (Carrier, error) {
		orders = append(orders, carrierOrder(cfg))
		if len(orders) > len(plan) {
			return nil, context.DeadlineExceeded
		}
		return plan[len(orders)-1], nil
	}
	t.Cleanup(func() { dialRace = saved })
	store := &earlyTickets{recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("t")}}}
	s := New(Config{Link: link, Tickets: store, AllowEarly: true})
	defer s.Close()
	go func() { _ = s.Start(context.Background()) }()
	select {
	case <-early.opened: // the 0-RTT session request; nobody answers
	case <-time.After(5 * time.Second):
		t.Fatal("no early session request on Q")
	}
	select {
	case ctrl := <-tc.opened:
		answer(ctrl, http.StatusOK)
	case <-time.After(5 * time.Second):
		t.Fatal("the unheard Q did not give way to T")
	}
	waitFor(t, 5*time.Second, func() bool { return s.Stats().Carrier == CarrierT })
	if s.qSeen.Load() {
		t.Fatal("qSeen is set although Q never carried the session")
	}
	select {
	case ctrl := <-q2.opened:
		answer(ctrl, http.StatusOK)
	case <-time.After(5 * time.Second):
		t.Fatal("no return try on Q after the unheard flight")
	}
	waitFor(t, 5*time.Second, func() bool { return s.Stats().Carrier == CarrierQ })
	if len(orders) != 3 || !slices.Equal(orders[1], []CarrierKind{CarrierT}) || !slices.Equal(orders[2], []CarrierKind{CarrierQ}) {
		t.Fatalf("dials %v, want the race, T alone, then Q alone", orders)
	}
}

// cold-return-q=off is the behaviour before R21: a session that T won at its start stays on T although QUIC was
// shown to work, and the head start has no floor.
func TestColdReturnQOff(t *testing.T) {
	r := newColdRig(t, map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: 700 * time.Millisecond},
		{CarrierT, raceA}: {delay: 5 * time.Millisecond},
	})
	exp.Set("recover-return-q=100,cold-return-q=off")
	go func() { _ = r.s.Start(context.Background()) }()
	r.next(t, CarrierT)
	r.waitCarrier(t, CarrierT)
	time.Sleep(quicGrace + 700*time.Millisecond)
	if ks := r.kinds(); !slices.Equal(ks, []CarrierKind{CarrierQ, CarrierT}) || r.s.Stats().Carrier != CarrierT {
		t.Fatalf("dials %v, carrier %v: want no return try and T", ks, r.s.Stats().Carrier)
	}
	low := false
	for range 2000 {
		low = low || headStart("unknown") < quicInitialPTO
	}
	if !low {
		t.Fatal("with the switch off the head start still has its floor")
	}
}

// cold-keep-q: the race's losing Q connection, complete within the grace, is not closed and dialed again: the
// session moves onto that very connection as soon as it is there, without waiting for recover-return-q's first try
// (5 s here) and without a third dial.
func TestColdStartKeepsLosingQ(t *testing.T) {
	r := newColdRig(t, map[dialKey]dialAnswer{
		{CarrierQ, raceA}: {delay: 700 * time.Millisecond},
		{CarrierT, raceA}: {delay: 5 * time.Millisecond},
	})
	exp.Set("recover-return-q=5000")
	started := make(chan error, 1)
	began := time.Now()
	go func() { started <- r.s.Start(context.Background()) }()
	tc := r.next(t, CarrierT)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	r.waitCarrier(t, CarrierT)
	q := r.next(t, CarrierQ) // the race's own Q connection: the session request arrives on it
	r.waitCarrier(t, CarrierQ)
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("back on Q after %v: the kept connection should not wait for the first timed try (5 s)", took)
	}
	select {
	case <-tc.done:
	case <-time.After(2 * time.Second):
		t.Fatal("T's connection was left open after the session moved to Q")
	}
	select {
	case <-q.done:
		t.Fatal("the kept Q connection was closed although the session is on it")
	default:
	}
	if ks := r.kinds(); !slices.Equal(ks, []CarrierKind{CarrierQ, CarrierT}) {
		t.Fatalf("dials %v, want the race's two and no more", ks)
	}
	if r.s.qSeen.Load() != true {
		t.Fatal("Q carries the session now: qSeen should be set")
	}
}

// A kept connection that nothing adopts is closed after spareHold; a second offer while one is held is refused; a
// path change and the session's end close it at once; the switches turned off keep nothing.
func TestSpareQBounded(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("")
	link, _ := testLink(t)
	s := New(Config{Link: link})
	defer s.Close()
	rebind := func(func() (uint64, bool)) {}
	closed := func(c *fakeCarrier, within time.Duration) bool {
		select {
		case <-c.done:
			return true
		case <-time.After(within):
			return false
		}
	}
	a, b := newFakeCarrier(), newFakeCarrier()
	if !s.keepQUIC(fakeQ{a}, rebind) {
		t.Fatal("the session did not take the connection")
	}
	if s.keepQUIC(fakeQ{b}, rebind) {
		t.Fatal("a second connection was taken while one is held")
	}
	if closed(a, spareHold/2) {
		t.Fatal("the kept connection was closed before its hold ran out")
	}
	if !closed(a, spareHold) {
		t.Fatalf("an idle kept connection was still open after %v", spareHold+spareHold/2)
	}
	if s.takeSpare() != nil {
		t.Fatal("a connection closed for idleness is still offered")
	}

	c := newFakeCarrier()
	if !s.keepQUIC(fakeQ{c}, rebind) {
		t.Fatal("not taken after the first one expired")
	}
	s.forgetQUIC() // a path change
	if !closed(c, time.Second) {
		t.Fatal("a path change left the kept connection open")
	}

	d := newFakeCarrier()
	if !s.keepQUIC(fakeQ{d}, rebind) {
		t.Fatal("not taken after a path change")
	}
	_ = s.Close()
	if !closed(d, time.Second) {
		t.Fatal("the session's end left the kept connection open")
	}
	if s.keepQUIC(fakeQ{newFakeCarrier()}, rebind) {
		t.Fatal("an ended session took a connection")
	}

	for _, off := range []string{"cold-keep-q=off", "cold-return-q=off", "recover-return-q=off"} {
		exp.Set(off)
		s2 := New(Config{Link: link})
		if s2.keepQUIC(fakeQ{newFakeCarrier()}, rebind) {
			t.Fatalf("%s: a connection was kept", off)
		}
		_ = s2.Close()
	}
}

// A kept connection's receive-window limit follows the attachment that adopts it: QUIC keeps one callback for the
// connection's life, and the limit must be the one announced on the connection's current session stream.
func TestWindowRefRebind(t *testing.T) {
	var ref windowRef
	if _, known := ref.limit(); known {
		t.Fatal("a limit before any attachment")
	}
	first := &attachment{}
	ref.rebind(first.streamWindow)
	if _, known := ref.limit(); known {
		t.Fatal("known before the first attachment's SETTINGS")
	}
	first.windowLimit.Store(1 << 20)
	first.settingsSeen.Store(true)
	if l, known := ref.limit(); !known || l != 1<<20 {
		t.Fatalf("limit %d known=%v, want the first attachment's", l, known)
	}
	second := &attachment{}
	ref.rebind(second.streamWindow)
	if _, known := ref.limit(); known {
		t.Fatal("after the adoption the old attachment's limit still applies: the new one has announced nothing yet")
	}
	second.windowLimit.Store(3 << 20)
	second.settingsSeen.Store(true)
	if l, known := ref.limit(); !known || l != 3<<20 {
		t.Fatalf("limit %d known=%v, want the adopting attachment's", l, known)
	}
}
