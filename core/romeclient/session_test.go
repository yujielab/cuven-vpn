package romeclient

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// fakeStream is a request stream: the client writes up (the server reads it), the server writes down.
type fakeStream struct {
	req      *http.Request
	upR      *io.PipeReader
	upW      *io.PipeWriter
	downR    *io.PipeReader
	downW    *io.PipeWriter
	response chan *http.Response
	// Write and CloseWrite must not overlap (http3's request stream is not safe for that): overlapped records it.
	writing, overlapped atomic.Bool
}

func newFakeStream(req *http.Request) *fakeStream {
	s := &fakeStream{req: req, response: make(chan *http.Response, 1)}
	s.upR, s.upW = io.Pipe()
	s.downR, s.downW = io.Pipe()
	return s
}

func (s *fakeStream) Read(b []byte) (int, error) { return s.downR.Read(b) }
func (s *fakeStream) Write(b []byte) (int, error) {
	if s.writing.Swap(true) {
		s.overlapped.Store(true)
	}
	defer s.writing.Store(false)
	return s.upW.Write(b)
}
func (s *fakeStream) CloseWrite() error {
	if s.writing.Swap(true) {
		s.overlapped.Store(true)
	}
	defer s.writing.Store(false)
	return s.upW.Close()
}
func (s *fakeStream) Reset() {
	s.upW.CloseWithError(errFlowFailed)
	s.downW.CloseWithError(errFlowFailed)
}
func (s *fakeStream) SendDatagram([]byte) error { return ErrNoDatagrams }
func (s *fakeStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (s *fakeStream) MaxDatagramPayload() int   { return 0 }
func (s *fakeStream) RaiseReceiveWindow(uint64) {}
func (s *fakeStream) Response(ctx context.Context) (*http.Response, error) {
	select {
	case r := <-s.response:
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// fakeCarrier is a carrier T connection whose handshake is complete, with a fixed exporter.
type fakeCarrier struct {
	opened chan *fakeStream
	done   chan struct{}
	once   sync.Once
}

func newFakeCarrier() *fakeCarrier {
	return &fakeCarrier{opened: make(chan *fakeStream, 8), done: make(chan struct{})}
}

var closedCh = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

func (c *fakeCarrier) Kind() CarrierKind { return CarrierT }
func (c *fakeCarrier) Open(_ context.Context, req *http.Request) (Stream, error) {
	s := newFakeStream(req)
	c.opened <- s
	return s, nil
}
func (c *fakeCarrier) Exporter() rome.Exporter {
	return func(label string, ctx []byte, n int) ([]byte, error) { return make([]byte, n), nil }
}
func (c *fakeCarrier) ServerName() string                 { return "relay.test" }
func (c *fakeCarrier) HandshakeComplete() <-chan struct{} { return closedCh }
func (c *fakeCarrier) Early() bool                        { return false }
func (c *fakeCarrier) ServerH3Settings() *http3.Settings  { return nil }
func (c *fakeCarrier) Close() error                       { c.once.Do(func() { close(c.done) }); return nil }
func (c *fakeCarrier) Done() <-chan struct{}              { return c.done }

// recordingTickets is a TicketStore that records what the session hands it.
type recordingTickets struct {
	noTickets
	mu      sync.Mutex
	put     []rome.TicketCapsule
	pending *rome.TicketCapsule
}

func (r *recordingTickets) Put(t rome.TicketCapsule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.put = append(r.put, t)
}

func (r *recordingTickets) Take() (*rome.TicketCapsule, *EarlyState, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.pending
	r.pending = nil
	return t, nil, t != nil
}

func (r *recordingTickets) puts() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.put)
}

func testLink(t *testing.T) (rome.Link, ed25519.PublicKey) {
	t.Helper()
	var l rome.Link
	l.Name, l.Port, l.SNI = "t", 443, "relay.test"
	l.Hosts = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	l.Seed[0] = 7
	return l, l.PrivateKey().Public().(ed25519.PublicKey)
}

// withFakeDial makes dialRace return the carriers from next, in order.
func withFakeDial(t *testing.T, carriers ...*fakeCarrier) {
	t.Helper()
	saved := dialRace
	var mu sync.Mutex
	dialRace = func(context.Context, *Config, tls.ClientSessionCache, *EarlyState) (Carrier, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(carriers) == 0 {
			return nil, errors.New("no more carriers")
		}
		c := carriers[0]
		carriers = carriers[1:]
		return c, nil
	}
	t.Cleanup(func() { dialRace = saved })
}

func answer(s *fakeStream, status int) {
	s.response <- &http.Response{StatusCode: status, Header: http.Header{}}
}

// R1: a type 1 login the server can verify, tickets and settings to the store, and GOAWAY "user disabled" ends the
// session with ErrRefused.
func TestSessionKeyLoginTicketsGoAway(t *testing.T) {
	link, pub := testLink(t)
	c := newFakeCarrier()
	withFakeDial(t, c)
	store := &recordingTickets{}
	s := New(Config{Link: link, Tickets: store})
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-c.opened
	auth, err := rome.ParseAuthorization(ctrl.req.Header.Get("Authorization"))
	if err != nil || auth.Type != rome.AuthKey {
		t.Fatalf("authorization %v %v", auth, err)
	}
	if !rome.VerifyKey(&auth, pub, c.Exporter(), "relay.test") {
		t.Fatal("the server cannot verify the login")
	}
	if ctrl.req.Header.Get(rome.HeaderSession) != "?1" || ctrl.req.Method != http.MethodConnect {
		t.Fatalf("not a carrier T session request: %v %v", ctrl.req.Method, ctrl.req.Header)
	}
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	var b []byte
	b = rome.AppendSettings(b, rome.Settings{rome.SettingResumeGraceMS: 30000})
	b = rome.AppendTicket(b, &rome.TicketCapsule{Ticket: []byte("opaque"), Lifetime: 3600})
	if _, err := ctrl.downW.Write(b); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for store.puts() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if store.puts() != 1 {
		t.Fatal("the ticket did not reach the store")
	}
	if _, err := ctrl.downW.Write(rome.AppendGoAway(nil, rome.GoAwayDisabled, 0)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY did not end the session")
	}
	if !errors.Is(s.Err(), ErrRefused) {
		t.Fatalf("err %v", s.Err())
	}
}

// GOAWAY 4 (maintenance; edge sends it when a reload changes the user's limits): the server ended the session, so the
// client closes the old connection at once (the server closes it about 1 s later otherwise) and logs in again after
// retry_after.
func TestSessionGoAwayMaintenanceClosesAndRetriesAfter(t *testing.T) {
	link, _ := testLink(t)
	first, second := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, first, second)
	s := New(Config{Link: link})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-first.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	sent := time.Now()
	if _, err := ctrl.downW.Write(rome.AppendGoAway(nil, rome.GoAwayMaintenance, 300)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first.Done():
		if d := time.Since(sent); d > 200*time.Millisecond {
			t.Fatalf("the old connection closed %v after the GOAWAY", d)
		}
	case <-time.After(time.Second):
		t.Fatal("the client kept the connection the server ended")
	}
	select {
	case c := <-second.opened:
		if d := time.Since(sent); d < 300*time.Millisecond {
			t.Fatalf("logged in again %v after the GOAWAY, before its retry_after", d)
		}
		answer(c, http.StatusOK)
	case <-time.After(5 * time.Second):
		t.Fatal("no login after the GOAWAY")
	}
}

// R1: a ticket the server refuses (spent before a restart) is dropped and the login is retried with the key.
func TestSessionSpentTicketRetriesWithKey(t *testing.T) {
	link, _ := testLink(t)
	first, second := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, first, second)
	store := &recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("spent")}}
	s := New(Config{Link: link, Tickets: store})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-first.opened
	if a, _ := rome.ParseAuthorization(ctrl.req.Header.Get("Authorization")); a.Type != rome.AuthTicket {
		t.Fatalf("first login type %d, want a ticket", a.Type)
	}
	answer(ctrl, http.StatusNotFound) // the website's answer to a spent ticket
	ctrl2 := <-second.opened
	if a, _ := rome.ParseAuthorization(ctrl2.req.Header.Get("Authorization")); a.Type != rome.AuthKey {
		t.Fatalf("retry login type %d, want the key", a.Type)
	}
	answer(ctrl2, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if store.puts() != 0 {
		t.Fatal("the spent ticket was put back")
	}
}

// 高安全模式 keeps no tickets: the session never asks the store.
func TestSessionHighSecurityNoTickets(t *testing.T) {
	link, _ := testLink(t)
	store := &recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("x")}}
	s := New(Config{Link: link, Tickets: store, HighSecurity: true})
	defer s.Close()
	if _, _, ok := s.tickets.Take(); ok {
		t.Fatal("高安全模式 used the ticket store")
	}
}

// Check (the engine's wake check) sends a PING; without a PONG within 3 s the session moves to a new connection,
// even with no flow active.
func TestSessionCheckReconnectsWithoutPong(t *testing.T) {
	link, _ := testLink(t)
	first, second := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, first, second)
	s := New(Config{Link: link})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-first.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	s.Check()
	select {
	case ctrl2 := <-second.opened:
		answer(ctrl2, http.StatusOK)
	case <-time.After(6 * time.Second):
		t.Fatal("no reconnect after an unanswered check")
	}
}

// earlyCarrier is a fakeCarrier whose handshake is still running (a 0-RTT flight) and may end without the PQ group.
type earlyCarrier struct {
	*fakeCarrier
	verified chan struct{}
}

func (c *earlyCarrier) HandshakeComplete() <-chan struct{} { return c.verified }

// earlyTickets hands out one ticket with 0-RTT allowed.
type earlyTickets struct{ recordingTickets }

func (e *earlyTickets) Take() (*rome.TicketCapsule, *EarlyState, bool) {
	t, _, ok := e.recordingTickets.Take()
	if !ok {
		return nil, nil, false
	}
	return t, &EarlyState{}, true
}

// R1: a 0-RTT (resumed) connection whose handshake ends without X25519MLKEM768 is closed by the carrier and never
// used: attach fails after the server's answer, and the ticket is not put back (the server saw it).
func TestSessionEarlyFailsClosedWithoutPQ(t *testing.T) {
	link, _ := testLink(t)
	c := &earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}
	saved := dialRace
	dialRace = func(context.Context, *Config, tls.ClientSessionCache, *EarlyState) (Carrier, error) { return c, nil }
	t.Cleanup(func() { dialRace = saved })
	store := &earlyTickets{recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("t")}}}
	s := New(Config{Link: link, Tickets: store, AllowEarly: true})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-c.opened
	a, _ := rome.ParseAuthorization(ctrl.req.Header.Get("Authorization"))
	if a.Type != rome.AuthTicket || !a.Early() {
		t.Fatalf("not an early ticket login: %+v", a)
	}
	answer(ctrl, http.StatusOK)
	_ = c.Close() // the handshake completed with a classical group: the carrier closes the connection
	// With early flows (built in) Start returns once the flight is offered, before the server's answer; either way
	// the connection must never be installed and the session must end with an error.
	select {
	case err := <-started:
		if err == nil {
			select {
			case <-s.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("attach did not fail")
			}
			if s.Err() == nil {
				t.Fatal("the session ended without an error")
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("attach did not fail")
	}
	s.mu.Lock()
	installed := s.att != nil
	s.mu.Unlock()
	if installed {
		t.Fatal("a connection without the PQ group was used")
	}
	if store.puts() != 0 {
		t.Fatal("the spent ticket was put back")
	}
}

// R1: without AllowEarly (高安全, 智能, persona) a ticket is used only after the handshake, never in 0-RTT.
func TestSessionNoEarlyWithoutAllowEarly(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	var gotEarly *EarlyState
	saved := dialRace
	dialRace = func(_ context.Context, _ *Config, _ tls.ClientSessionCache, early *EarlyState) (Carrier, error) {
		gotEarly = early
		return c, nil
	}
	t.Cleanup(func() { dialRace = saved })
	store := &earlyTickets{recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("t")}}}
	s := New(Config{Link: link, Tickets: store})
	defer s.Close()
	go func() { _ = s.Start(context.Background()) }()
	ctrl := <-c.opened
	if gotEarly != nil {
		t.Fatal("dialed for 0-RTT without AllowEarly")
	}
	if a, _ := rome.ParseAuthorization(ctrl.req.Header.Get("Authorization")); a.Type != rome.AuthTicket || a.Early() {
		t.Fatalf("want a 1-RTT ticket login, got %+v", a)
	}
	answer(ctrl, http.StatusOK)
}

// requirePQ accepts only X25519MLKEM768 (spec §4.3).
func TestRequirePQ(t *testing.T) {
	if requirePQ(tls.ConnectionState{CurveID: tls.X25519MLKEM768}) != nil {
		t.Fatal("PQ refused")
	}
	for _, c := range []tls.CurveID{0, tls.X25519, tls.CurveP256} {
		if requirePQ(tls.ConnectionState{CurveID: c}) == nil {
			t.Fatalf("group %v accepted", c)
		}
	}
}

// R3 (a): re-attaching backs off exponentially: five fast-failing attaches wait at least ¾ of 1+2+4+8+16 bases.
func TestSessionReattachBacksOff(t *testing.T) {
	saved := retryBase
	retryBase = 10 * time.Millisecond
	t.Cleanup(func() { retryBase = saved })
	link, _ := testLink(t)
	first, last := newFakeCarrier(), newFakeCarrier()
	var mu sync.Mutex
	calls := 0
	var lostAt, sixthAt time.Time
	savedRace := dialRace
	dialRace = func(context.Context, *Config, tls.ClientSessionCache, *EarlyState) (Carrier, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		switch {
		case calls == 1:
			return first, nil
		case calls <= 6:
			return nil, errors.New("refused at once")
		default:
			sixthAt = time.Now()
			return last, nil
		}
	}
	t.Cleanup(func() { dialRace = savedRace })
	s := New(Config{Link: link})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-first.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	lostAt = time.Now()
	_ = first.Close()
	select {
	case c := <-last.opened:
		answer(c, http.StatusOK)
	case <-time.After(5 * time.Second):
		t.Fatal("no re-attach")
	}
	mu.Lock()
	waited := sixthAt.Sub(lostAt)
	mu.Unlock()
	if min := time.Duration(0.75 * float64(10+20+40+80+160) * float64(time.Millisecond)); waited < min {
		t.Fatalf("five failures took %v, want at least %v (backoff)", waited, min)
	}
}

// R3 MAJOR: the backoff covers the whole cycle. A path that lets every login through and kills the connection 10 ms
// later never turns into a login per RTT: five such cycles take at least the backoff's first four waits. A path
// change skips the wait once; a flurry of them (rate-limited) does not.
func TestSessionBacksOffAttachmentsThatDieAtOnce(t *testing.T) {
	saved := retryBase
	retryBase = 20 * time.Millisecond
	t.Cleanup(func() { retryBase = saved })
	link, _ := testLink(t)
	var mu sync.Mutex
	var dials []time.Time
	savedRace := dialRace
	carriers := make(chan *fakeCarrier, 16)
	dialRace = func(context.Context, *Config, tls.ClientSessionCache, *EarlyState) (Carrier, error) {
		c := newFakeCarrier()
		mu.Lock()
		dials = append(dials, time.Now())
		mu.Unlock()
		carriers <- c
		return c, nil
	}
	t.Cleanup(func() { dialRace = savedRace })
	s := New(Config{Link: link})
	defer s.Close()
	go func() { _ = s.Start(context.Background()) }()
	cycle := func() (closed time.Time) {
		t.Helper()
		select {
		case c := <-carriers:
			ctrl := <-c.opened
			answer(ctrl, http.StatusOK)
			go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
			time.Sleep(10 * time.Millisecond)
			closed = time.Now()
			_ = c.Close()
		case <-time.After(5 * time.Second):
			t.Fatal("no re-attach")
		}
		return closed
	}
	dialsAt := func(i int) time.Time {
		mu.Lock()
		defer mu.Unlock()
		return dials[i]
	}
	for range 6 {
		cycle()
	}
	if waited, min := dialsAt(5).Sub(dialsAt(0)), time.Duration(0.75*float64(20+40+80+160)*float64(time.Millisecond)); waited < min {
		t.Fatalf("five cycles took %v, want at least %v (backoff)", waited, min)
	}
	// A path change skips the wait once and starts the backoff over.
	cycle() // the 7th attachment, re-attached after ≥ 240 ms
	time.Sleep(5 * time.Millisecond)
	s.Reconnect(ReconnectPathChange) // ends that wait at once
	cycle()
	if gap := dialsAt(7).Sub(dialsAt(6)); gap > 200*time.Millisecond {
		t.Fatalf("a path change left the backoff waiting %v", gap)
	}
	// The backoff grows again; a second path change within pathResetEvery neither skips nor resets it.
	for range 4 {
		cycle()
	}
	closed := cycle() // the 13th dies; its backoff is ≥ 0.75 × 640 ms
	s.Reconnect(ReconnectPathChange)
	cycle()
	if gap := dialsAt(13).Sub(closed); gap < time.Duration(0.75*320*float64(time.Millisecond)) {
		t.Fatalf("a second path change within %v cut the backoff to %v", pathResetEvery, gap)
	}
}

// R3: traffic carried for a while proves nothing. A path that answers PONGs for 3.5 s and then kills the connection,
// every time, never resets the backoff: five such cycles wait at least its first four delays on top of their
// lifetimes. Only an attachment that lived healthyAfter (30 s) starts the backoff over.
func TestSessionPongsDoNotResetBackoff(t *testing.T) {
	if testing.Short() {
		t.Skip("five 3.5 s lifetimes")
	}
	const lifetime = 3500 * time.Millisecond
	saved := retryBase
	retryBase = 100 * time.Millisecond
	t.Cleanup(func() { retryBase = saved })
	link, _ := testLink(t)
	var mu sync.Mutex
	var dials []time.Time
	carriers := make(chan *fakeCarrier, 16)
	savedRace := dialRace
	dialRace = func(context.Context, *Config, tls.ClientSessionCache, *EarlyState) (Carrier, error) {
		c := newFakeCarrier()
		mu.Lock()
		dials = append(dials, time.Now())
		mu.Unlock()
		carriers <- c
		return c, nil
	}
	t.Cleanup(func() { dialRace = savedRace })
	s := New(Config{Link: link})
	defer s.Close()
	go func() { _ = s.Start(context.Background()) }()
	var lived time.Duration
	for range 6 {
		select {
		case c := <-carriers:
			ctrl := <-c.opened
			answer(ctrl, http.StatusOK)
			go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
			start := time.Now()
			for id := uint64(1); time.Since(start) < lifetime; id++ { // PONGs all along, as for an active flow
				_, _ = ctrl.downW.Write(rome.AppendPing(nil, rome.CapsulePong, id, nil))
				time.Sleep(250 * time.Millisecond)
			}
			lived += time.Since(start)
			_ = c.Close()
		case <-time.After(10 * time.Second):
			t.Fatal("no re-attach")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	waited := dials[5].Sub(dials[0]) - lived + lifetime // the sixth is still alive
	if min := time.Duration(0.75 * float64(100+200+400+800) * float64(time.Millisecond)); waited < min {
		t.Fatalf("five cycles waited %v besides their lifetimes, want at least %v (backoff)", waited, min)
	}
}

// R3 (b): a UDP-only session is watched like a TCP one: the server stops answering → a reconnect within ~3–4 s.
func TestSessionUDPOnlyDeadPath(t *testing.T) {
	link, _ := testLink(t)
	first, second := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, first, second)
	s := New(Config{Link: link})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-first.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }() // the server reads but never answers (no PONG)
	udp, err := s.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
				_ = udp.Send([]byte("q"), "198.51.100.53:443")
			}
		}
	}()
	select {
	case c := <-second.opened:
		answer(c, http.StatusOK)
	case <-time.After(6 * time.Second):
		t.Fatal("a UDP-only session never noticed the dead path")
	}
}

// R3 (c): Close ends a flow parked for a resume: Read and Write return an error instead of waiting for good.
func TestSessionCloseFailsParkedFlow(t *testing.T) {
	link, _ := testLink(t)
	first, second := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, first, second)
	s := New(Config{Link: link})
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-first.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	conn, err := s.OpenTCP(context.Background(), "198.51.100.9:443")
	if err != nil {
		t.Fatal(err)
	}
	str := <-first.opened
	answer(str, http.StatusOK)
	go func() { _, _ = io.Copy(io.Discard, str.upR) }()
	_ = first.Close() // lost: the flow waits for a resume that the second connection never answers
	<-second.opened
	read := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 8)); read <- err }()
	time.Sleep(100 * time.Millisecond)
	_ = s.Close()
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("Read returned no error after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a flow parked for a resume outlived Close")
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("Write succeeded after Close")
	}
}

// The old connection remains open during handover. Exercise the dial config
// that QUIC keeps for window auto-tuning and both live capsule readers.
func TestSettingsAcrossReconnect(t *testing.T) {
	link, _ := testLink(t)
	store := NewTicketStore(link)
	s := New(Config{Link: link, Tickets: store})
	defer s.Close()
	saved := dialRace
	defer func() { dialRace = saved }()

	attach := func() (*attachment, *Config, *fakeStream) {
		t.Helper()
		var cfg *Config
		c := newFakeCarrier()
		dialRace = func(_ context.Context, dialCfg *Config, _ tls.ClientSessionCache, _ *EarlyState) (Carrier, error) {
			cfg = dialCfg
			return fakeQ{c}, nil
		}
		go func() { answer(<-c.opened, http.StatusOK) }()
		a, err := s.attachOnly(t.Context(), CarrierQ)
		if err != nil {
			t.Fatal(err)
		}
		ctrl := a.ctrl.(*fakeStream)
		t.Cleanup(func() { ctrl.Reset(); a.kill() })
		return a, cfg, ctrl
	}
	send := func(ctrl *fakeStream, buffer uint64, ticket string) {
		t.Helper()
		b := rome.AppendSettings(nil, rome.Settings{rome.SettingResumeBuffer: buffer})
		if ticket != "" {
			b = rome.AppendTicket(b, &rome.TicketCapsule{Ticket: []byte(ticket), Lifetime: 3600})
		}
		// A second pipe write waits until the previous capsules were handled.
		for _, payload := range [][]byte{b, rome.AppendCapsule(nil, rome.CapsulePadding, nil)} {
			if _, err := ctrl.downW.Write(payload); err != nil {
				t.Fatal(err)
			}
		}
	}

	first, oldCfg, oldCtrl := attach()
	if !s.install(first) {
		t.Fatal("first install failed")
	}
	send(oldCtrl, 8<<20, "")
	if !windowAllowed(oldCfg, 1<<20) {
		t.Fatal("first connection did not apply its settings")
	}
	next, newCfg, ctrl := attach()
	defer next.kill()
	if windowAllowed(newCfg, 1<<20) {
		t.Error("new connection grew before its own SETTINGS")
	}
	send(ctrl, 1<<20, "new") // read before install
	if !s.install(next) {
		t.Fatal("second install failed")
	}
	if !windowAllowed(oldCfg, 1<<20) {
		t.Error("new connection shrank the old connection's window")
	}
	send(oldCtrl, 8<<20, "late")
	if !windowAllowed(newCfg, 700<<10) || windowAllowed(newCfg, 1<<20) {
		t.Error("late SETTINGS replaced the new connection's window limit")
	}
	if ticket, _, ok := store.Take(); !ok || string(ticket.Ticket) != "new" {
		t.Error("late ticket displaced the new connection's ticket")
	}
	st := store.(*ticketStore)
	st.mu.Lock()
	defer st.mu.Unlock()
	if got := st.settings[rome.SettingResumeBuffer]; got != 1<<20 {
		t.Errorf("remembered RESUME_BUFFER %d from the wrong connection", got)
	}
}

// A GOAWAY on a replacement can arrive before install, and the previous
// connection's GOAWAY may still arrive afterwards. Neither should make
// supervise abandon the other connection.
func TestGoAwayDuringHandover(t *testing.T) {
	s := New(Config{})
	defer s.Close()
	old := &attachment{s: s, c: newFakeCarrier(), ctrl: newFakeStream(nil), dead: make(chan struct{})}
	next := &attachment{s: s, c: newFakeCarrier(), ctrl: newFakeStream(nil), dead: make(chan struct{})}
	defer old.kill()
	defer next.kill()
	if !s.install(old) {
		t.Fatal("first install failed")
	}
	next.requestReconnect(ReconnectGoAway)
	if len(s.reconnect) != 0 {
		t.Error("standby connection interrupted the current one")
	}
	if !s.install(next) {
		t.Fatal("replacement install failed")
	}
	select {
	case <-s.reconnect:
	default:
		t.Fatal("lost pending GOAWAY on replacement")
	}
	old.requestReconnect(ReconnectGoAway)
	if len(s.reconnect) != 0 {
		t.Error("stale GOAWAY interrupted the replacement")
	}
}
