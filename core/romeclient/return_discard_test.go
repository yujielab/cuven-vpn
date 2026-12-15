package romeclient

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

func ticketCapsule(name string) []byte {
	return rome.AppendTicket(nil, &rome.TicketCapsule{Lifetime: 3600, Ticket: []byte(name)})
}

func (m *memTickets) names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, t := range m.held {
		out = append(out, string(t.Ticket))
	}
	return out
}

func hasName(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// discardRig is a session that an outage moved from Q to T (so the return tries run), with a ticket store that
// hands out what was put in, and the T attachment's session stream.
func newDiscardRig(t *testing.T, q2 *fakeCarrier) (r *returnRig, store *memTickets, tc *fakeCarrier, tctrl *fakeStream) {
	t.Helper()
	q1 := newFakeCarrier()
	tc = newFakeCarrier()
	r = newReturnRig(t, "recover-return-q=300", fakeQ{q1}, tc, fakeQ{q2})
	store = &memTickets{}
	r.s.tickets = store
	started := make(chan error, 1)
	go func() { started <- r.s.Start(context.Background()) }()
	select {
	case ctrl := <-q1.opened:
		answer(ctrl, http.StatusOK)
	case <-time.After(5 * time.Second):
		t.Fatal("no login on Q")
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	waitInstalled(t, r.s)
	_ = q1.Close() // the outage
	select {
	case tctrl = <-tc.opened:
		answer(tctrl, http.StatusOK)
		go func() { _, _ = io.Copy(io.Discard, tctrl.upR) }()
	case <-time.After(5 * time.Second):
		t.Fatal("no session request on T")
	}
	waitFor(t, 5*time.Second, func() bool { return r.s.Stats().Carrier == CarrierT })
	return r, store, tc, tctrl
}

// A return try whose attachment cannot take the session (the server did not resume it, and T carries a flow) is
// discarded without a trace: the new session it made is ended as Close ends one (the session stream's FIN), the
// ticket it was sent is not stored, and the T attachment's tickets still are, a late one included.
func TestDiscardedReturnLeavesNoTrace(t *testing.T) {
	q2 := newFakeCarrier()
	r, store, tc, tctrl := newDiscardRig(t, q2)
	// A flow on T: the session has something to lose.
	flowDone := make(chan struct{})
	go func() {
		defer close(flowDone)
		c, err := r.s.OpenTCP(context.Background(), "198.51.100.9:443")
		if err == nil {
			t.Cleanup(func() { c.Close() })
		}
	}()
	select {
	case fl := <-tc.opened:
		answer(fl, http.StatusOK)
		go func() { _, _ = io.Copy(io.Discard, fl.upR) }()
	case <-time.After(5 * time.Second):
		t.Fatal("no flow request on T")
	}
	<-flowDone
	// The ticket that lets the return be tried at all (a session with flows needs one).
	if _, err := tctrl.downW.Write(ticketCapsule("T-first")); err != nil {
		t.Fatal(err)
	}

	// The return try: the server answers 200 without resuming (a new session), and sends that session's ticket.
	var qctrl *fakeStream
	select {
	case qctrl = <-q2.opened:
	case <-time.After(10 * time.Second):
		t.Fatal("no return try on Q")
	}
	fin := make(chan struct{})
	go func() { // the server's side of the Q session stream: it sees the client's FIN, and ends its own
		_, _ = io.Copy(io.Discard, qctrl.upR)
		close(fin)
		_ = qctrl.downW.Close()
	}()
	answer(qctrl, http.StatusOK)
	go func() { _, _ = qctrl.downW.Write(ticketCapsule("Q-discarded")) }()

	select {
	case <-fin:
	case <-time.After(5 * time.Second):
		t.Fatal("the discarded session was not ended with the session stream's FIN")
	}
	select {
	case <-q2.done:
	case <-time.After(closeGrace + 2*time.Second):
		t.Fatal("the discarded attachment's connection was left open")
	}
	if c := r.s.Stats().Carrier; c != CarrierT {
		t.Fatalf("the session is on %v, want still T", c)
	}
	// T's attachment still owns the tickets: one that arrives after the discarded try is stored.
	if _, err := tctrl.downW.Write(ticketCapsule("T-late")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return hasName(store.names(), "T-late") })
	if names := store.names(); hasName(names, "Q-discarded") {
		t.Fatalf("the store holds the discarded session's ticket: %v", names)
	}
}

// A return try that takes the session is promoted at its install: the ticket it was sent before is stored then,
// and the T attachment's later tickets are not.
func TestInstalledReturnTakesTheTickets(t *testing.T) {
	q2 := newFakeCarrier()
	r, store, _, tctrl := newDiscardRig(t, q2)
	var qctrl *fakeStream
	select {
	case qctrl = <-q2.opened:
	case <-time.After(10 * time.Second):
		t.Fatal("no return try on Q")
	}
	go func() { _, _ = io.Copy(io.Discard, qctrl.upR) }()
	// The ticket follows the 200 at once: it reaches the client before the attachment is installed.
	answer(qctrl, http.StatusOK)
	if _, err := qctrl.downW.Write(ticketCapsule("Q-installed")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return r.s.Stats().Carrier == CarrierQ })
	waitFor(t, 5*time.Second, func() bool { return hasName(store.names(), "Q-installed") })
	go func() { _, _ = tctrl.downW.Write(ticketCapsule("T-after-the-move")) }()
	time.Sleep(200 * time.Millisecond)
	if names := store.names(); hasName(names, "T-after-the-move") {
		t.Fatalf("a ticket from the attachment the session left was stored: %v", names)
	}
}
