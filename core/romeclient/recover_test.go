package romeclient

import (
	"context"
	"crypto/tls"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// fakeQ is a fake carrier Q.
type fakeQ struct{ *fakeCarrier }

func (fakeQ) Kind() CarrierKind { return CarrierQ }

// returnRig is a session that Start attaches on carrier Q (first) or T, whose dials are recorded: each dial gets
// the next carrier of plan.
type returnRig struct {
	s      *Session
	mu     sync.Mutex
	orders [][]CarrierKind
}

func newReturnRig(t *testing.T, set string, plan ...Carrier) *returnRig {
	t.Helper()
	exp.Set(set)
	t.Cleanup(func() { exp.Set("") })
	link, _ := testLink(t)
	r := &returnRig{}
	saved := dialRace
	dialRace = func(_ context.Context, cfg *Config, _ tls.ClientSessionCache, _ *EarlyState) (Carrier, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.orders = append(r.orders, carrierOrder(cfg))
		if len(r.orders) > len(plan) {
			return nil, context.DeadlineExceeded
		}
		return plan[len(r.orders)-1], nil
	}
	t.Cleanup(func() { dialRace = saved })
	r.s = New(Config{Link: link, Tickets: &recordingTickets{}})
	t.Cleanup(func() { r.s.Close() })
	return r
}

func (r *returnRig) dials() [][]CarrierKind {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.orders)
}

// attachOn answers the session request on c and waits until the session's carrier is want.
func (r *returnRig) attachOn(t *testing.T, c *fakeCarrier, want CarrierKind) {
	t.Helper()
	select {
	case ctrl := <-c.opened:
		answer(ctrl, http.StatusOK)
	case <-time.After(5 * time.Second):
		t.Fatalf("no session request on the %v connection", want)
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.s.Stats().Carrier != want {
		if time.Now().After(deadline) {
			t.Fatalf("carrier %v, want %v", r.s.Stats().Carrier, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// outageToT is Q's connection dying and the re-attach landing on T.
func (r *returnRig) outageToT(t *testing.T, q, tc *fakeCarrier) {
	t.Helper()
	started := make(chan error, 1)
	go func() { started <- r.s.Start(context.Background()) }()
	select {
	case ctrl := <-q.opened:
		answer(ctrl, http.StatusOK)
	case <-time.After(5 * time.Second):
		t.Fatal("no login on Q")
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	_ = q.Close() // the outage
	r.attachOn(t, tc, CarrierT)
}

// recover-return-q: a session that Q carried and an outage moved to T tries Q alone, and moves back when it attaches;
// T's connection is closed.
func TestReturnToQAfterOutage(t *testing.T) {
	q1, tc, q2 := newFakeCarrier(), newFakeCarrier(), newFakeCarrier()
	r := newReturnRig(t, "recover-return-q=100", fakeQ{q1}, tc, fakeQ{q2})
	r.outageToT(t, q1, tc)
	r.attachOn(t, q2, CarrierQ)
	select {
	case <-tc.Done():
	case <-time.After(time.Second):
		t.Fatal("T's connection was left open")
	}
	d := r.dials()
	if len(d) != 3 || !slices.Equal(d[2], []CarrierKind{CarrierQ}) {
		t.Fatalf("dials %v, want the third on Q alone", d)
	}
}

// Without the switch, or when Q never carried the session, the session stays on T and dials nothing more.
func TestReturnToQOffOrNeverQ(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		q1, tc := newFakeCarrier(), newFakeCarrier()
		r := newReturnRig(t, "", fakeQ{q1}, tc, fakeQ{newFakeCarrier()})
		r.outageToT(t, q1, tc)
		time.Sleep(400 * time.Millisecond)
		if d := r.dials(); len(d) != 2 || r.s.Stats().Carrier != CarrierT {
			t.Fatalf("dials %v, carrier %v: want 2 dials and T", d, r.s.Stats().Carrier)
		}
	})
	t.Run("never-q", func(t *testing.T) {
		tc := newFakeCarrier()
		r := newReturnRig(t, "recover-return-q=100", tc, fakeQ{newFakeCarrier()})
		go func() { _ = r.s.Start(context.Background()) }()
		r.attachOn(t, tc, CarrierT)
		time.Sleep(400 * time.Millisecond)
		if d := r.dials(); len(d) != 1 || r.s.Stats().Carrier != CarrierT {
			t.Fatalf("dials %v, carrier %v: want 1 dial and T", d, r.s.Stats().Carrier)
		}
	})
}

// A try that fails leaves T carrying the session; the next try, at double the wait, can still return it to Q.
func TestReturnToQRetries(t *testing.T) {
	q1, tc, q3 := newFakeCarrier(), newFakeCarrier(), newFakeCarrier()
	failing := newFakeCarrier()
	r := newReturnRig(t, "recover-return-q=100", fakeQ{q1}, tc, fakeQ{failing}, fakeQ{q3})
	r.outageToT(t, q1, tc)
	select {
	case ctrl := <-failing.opened:
		answer(ctrl, http.StatusServiceUnavailable) // refused twice (ticket, then key): this try fails
	case <-time.After(5 * time.Second):
		t.Fatal("no first try")
	}
	r.attachOn(t, q3, CarrierQ)
	if st := r.s.Stats(); st.Carrier != CarrierQ {
		t.Fatalf("carrier %v, want q", st.Carrier)
	}
}
