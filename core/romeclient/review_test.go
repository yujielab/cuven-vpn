package romeclient

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// Review B: a control write that blocks (a full TCP buffer, a blackholed path) must not stall supervise: a Check's
// PING goes into a session stream nobody drains, then a path change still moves the session to a new connection.
func TestSuperviseNotBlockedByControlWrite(t *testing.T) {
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
	// The session stream's uplink is never read: every write on it blocks.
	s.Check()
	time.Sleep(100 * time.Millisecond)
	s.Reconnect(ReconnectPathChange)
	select {
	case c := <-second.opened:
		answer(c, http.StatusOK)
	case <-time.After(3 * time.Second):
		t.Fatal("a blocked control write held supervise: no re-attach after a path change")
	}
}

// reviewFlow is a flow on a fake attachment of an unstarted session, for the resume races.
func reviewFlow(t *testing.T) (*Session, *flow, *attachment, *fakeCarrier) {
	t.Helper()
	link, _ := testLink(t)
	s := New(Config{Link: link})
	t.Cleanup(func() { _ = s.Close() })
	c := newFakeCarrier()
	a := &attachment{s: s, c: c, dead: make(chan struct{}), ctrlq: make(chan []byte, ctrlQueue)}
	f := &flow{s: s, id: 1, target: "198.51.100.9:443", buf: newResumeBuffer(s)}
	f.cnd = sync.NewCond(&f.mu)
	s.mu.Lock()
	s.flows[f.id] = f
	s.mu.Unlock()
	return s, f, a, c
}

func answerResume(str *fakeStream, offset uint64) {
	h := http.Header{}
	h.Set(rome.HeaderFlow, rome.FlowHeader{ID: 1, Offset: offset, Resume: true}.String())
	str.response <- &http.Response{StatusCode: http.StatusOK, Header: h}
}

// Review C (activate): the first stream's 200 arriving after a reattach must not make the old stream readable again
// (the device would read bytes the resume re-requests).
func TestActivateAfterReattachLeavesOldStream(t *testing.T) {
	_, f, a, _ := reviewFlow(t)
	old := newFakeStream(nil)
	f.mu.Lock()
	f.str, f.att, f.writable = old, a, true
	f.resumeGen, f.writable, f.readable = 1, false, false // reattach ran
	f.mu.Unlock()
	answer(old, http.StatusOK)
	if err := f.activate(context.Background(), old, a); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readable {
		t.Fatal("the old stream became readable after a reattach")
	}
}

// Review C (resume): a resume superseded while it resends must not mark the flow readable or writable on its stream.
func TestSupersededResumeLeavesFlow(t *testing.T) {
	_, f, a, c := reviewFlow(t)
	f.mu.Lock()
	f.sent = uint64(len("uplink"))
	f.mu.Unlock()
	f.buf.Sent([]byte("uplink"))
	done := make(chan struct{})
	go func() { f.resume(a, 0, 0); close(done) }()
	str := <-c.opened
	answerResume(str, 0)
	buf := make([]byte, 1) // the resend is blocked in Write until this read
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	f.resumeGen++ // a newer reattach while the resend is in flight
	f.writable, f.readable = false, false
	f.mu.Unlock()
	go func() { _, _ = io.Copy(io.Discard, str.upR) }()
	_ = buf
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readable || f.writable {
		t.Fatalf("a superseded resume marked the flow readable %v writable %v", f.readable, f.writable)
	}
}

// Review J: a resend write that fails on a live connection fails the flow instead of leaving it hanging.
func TestResumeResendErrorFailsFlow(t *testing.T) {
	_, f, a, c := reviewFlow(t)
	f.mu.Lock()
	f.sent = uint64(len("uplink"))
	f.mu.Unlock()
	f.buf.Sent([]byte("uplink"))
	done := make(chan struct{})
	go func() { f.resume(a, 0, 0); close(done) }()
	str := <-c.opened
	str.upR.CloseWithError(errCut) // the resend's write fails; the connection itself lives
	answerResume(str, 0)
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed == nil {
		t.Fatalf("the flow hangs: failed %v, writable %v, readable %v", f.failed, f.writable, f.readable)
	}
}

// Review N: a flow that failed meanwhile is not given the resumed stream; the stream is reset.
func TestResumeOnFailedFlowResetsStream(t *testing.T) {
	_, f, a, c := reviewFlow(t)
	done := make(chan struct{})
	go func() { f.resume(a, 0, 0); close(done) }()
	str := <-c.opened
	f.mu.Lock()
	f.failed = errFlowFailed
	f.mu.Unlock()
	answerResume(str, 0)
	<-done
	f.mu.Lock()
	installed := f.str == Stream(str)
	f.mu.Unlock()
	if installed {
		t.Fatal("the resumed stream was installed on a failed flow")
	}
	if _, err := str.upW.Write([]byte("x")); err == nil {
		t.Fatal("the resumed stream was not reset")
	}
}

// Review G: Close while Start is attaching: Start returns an error, and the connection it made is closed.
func TestCloseDuringStart(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	withFakeDial(t, c)
	s := New(Config{Link: link})
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-c.opened
	_ = s.Close()
	answer(ctrl, http.StatusOK)
	// With pipelining (built in) Start may already have returned at the offer; without it, it fails after Close.
	if err := <-started; err == nil && !s.pipeline {
		t.Fatal("Start returned nil after Close")
	}
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("the connection Start made after Close was leaked")
	}
}

// Review I: a Reconnect queued while re-attaching does not tear down the attachment that re-attach installs.
func TestQueuedReconnectSparesNextAttachment(t *testing.T) {
	saved := retryBase
	retryBase = 200 * time.Millisecond
	t.Cleanup(func() { retryBase = saved })
	link, _ := testLink(t)
	first, second, third := newFakeCarrier(), newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, first, second, third)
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
	_ = first.Close() // dead path: run re-attaches after its backoff
	time.Sleep(50 * time.Millisecond)
	s.Reconnect(ReconnectWake) // queued during the backoff, for the connection that is already gone
	ctrl2 := <-second.opened
	answer(ctrl2, http.StatusOK)
	go func() { _, _ = io.Copy(io.Discard, ctrl2.upR) }()
	select {
	case <-third.opened:
		t.Fatal("the queued Reconnect tore down the new attachment")
	case <-time.After(time.Second):
	}
}

// Review K: OpenTCP while the session is detached honours its context.
func TestOpenTCPDetachedHonoursContext(t *testing.T) {
	link, _ := testLink(t)
	first := newFakeCarrier()
	withFakeDial(t, first) // no second carrier: re-attach keeps failing
	s := New(Config{Link: link})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-first.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.OpenTCP(ctx, "198.51.100.9:443"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("OpenTCP succeeded while detached")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OpenTCP ignored its context while the session was detached")
	}
}

// Review O: a flow whose both directions ended is kept (resumable) until the server acknowledged its uplink tail; the
// acknowledgement finishes it.
func TestFinishWaitsForUplinkAck(t *testing.T) {
	_, f, a, _ := reviewFlow(t)
	f.mu.Lock()
	f.att = a
	f.mu.Unlock()
	tail := []byte("the uplink tail")
	f.buf.Sent(tail)
	f.mu.Lock()
	f.sent, f.upEOF, f.downEOF = uint64(len(tail)), true, true
	f.mu.Unlock()
	f.finishIfDone()
	f.mu.Lock()
	finished := f.finished
	f.mu.Unlock()
	if finished {
		t.Fatal("the flow finished before the server acknowledged its uplink tail")
	}
	f.acked(uint64(len(tail)))
	f.mu.Lock()
	finished = f.finished
	f.mu.Unlock()
	if !finished {
		t.Fatal("the flow did not finish once its uplink was acknowledged")
	}
}

// Review M: a fully acknowledged buffer gives back a large backing array (it is not charged to the session budget).
func TestAckedBufferReleasesArray(t *testing.T) {
	link, _ := testLink(t)
	s := New(Config{Link: link})
	defer s.Close()
	k := newResumeBuffer(s).(*keepBuffer)
	k.Sent(make([]byte, 200<<10))
	k.Acked(200 << 10)
	k.mu.Lock()
	defer k.mu.Unlock()
	if c := cap(k.data); c > 16<<10 {
		t.Fatalf("a fully acknowledged buffer keeps a %d-byte array", c)
	}
}

// Review L: a ticket taken and put back unsent keeps its absolute expiry; the Take→Put gap does not extend it.
func TestTicketPutBackKeepsExpiry(t *testing.T) {
	link, _ := testLink(t)
	now := time.Unix(1_800_000_000, 0)
	saved := ticketNow
	ticketNow = func() time.Time { return now }
	t.Cleanup(func() { ticketNow = saved })
	store := NewTicketStore(link)
	store.Put(rome.TicketCapsule{Ticket: []byte("ticket"), Lifetime: 100})
	tk, _, ok := store.Take()
	if !ok {
		t.Fatal("no ticket")
	}
	now = now.Add(10 * time.Second) // a dial attempt
	store.Put(*tk)                  // put back unsent
	now = now.Add(95 * time.Second) // 105 s after it was stored with a 100 s lifetime
	if _, _, ok := store.Take(); ok {
		t.Fatal("a ticket put back unsent outlived its expiry")
	}
}

// doneHandshakeCarrier is an earlyCarrier whose transport handshake has completed (1-RTT) while its verified channel
// is not closed yet (the PQ check runs on a background goroutine).
type doneHandshakeCarrier struct{ *earlyCarrier }

func (doneHandshakeCarrier) Handshaking() bool { return false }

// Review E: a ticket login after a completed 1-RTT handshake is not marked early (it carries the exporter binding),
// even while the carrier's verified channel lags behind.
func TestTicketLoginAfterHandshakeNotEarly(t *testing.T) {
	link, _ := testLink(t)
	ec := &earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}
	c := doneHandshakeCarrier{ec}
	saved := dialRace
	dialRace = func(context.Context, *Config, tls.ClientSessionCache, *EarlyState) (Carrier, error) { return c, nil }
	t.Cleanup(func() { dialRace = saved })
	store := &earlyTickets{recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("t")}}}
	s := New(Config{Link: link, Tickets: store, AllowEarly: true})
	defer s.Close()
	go func() { _ = s.Start(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	close(ec.verified) // the PQ check passes
	var ctrl *fakeStream
	select {
	case ctrl = <-ec.opened:
	case <-time.After(3 * time.Second):
		t.Fatal("no session request")
	}
	a, err := rome.ParseAuthorization(ctrl.req.Header.Get("Authorization"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Type != rome.AuthTicket || a.Early() {
		t.Fatalf("a ticket login after a 1-RTT handshake went out as early: %+v", a)
	}
	answer(ctrl, http.StatusOK)
}

// earlyQ is an early carrier Q still in its handshake.
type earlyQ struct{ *earlyCarrier }

func (earlyQ) Kind() CarrierKind { return CarrierQ }
func (q earlyQ) Handshaking() bool {
	select {
	case <-q.verified:
		return false
	default:
		return true
	}
}

// Review D: a 0-RTT carrier Q returned before its handshake completes does not count as QUIC working (it would clear
// the QUIC-blocked mark): that is recorded once the handshake completes, and a handshake that never completes marks
// QUIC blocked, so the next attach starts with carrier T.
func TestEarlyQRememberedAfterHandshake(t *testing.T) {
	link, _ := testLink(t)
	cfg := &Config{Link: link, Network: "wifi:test"}
	now := time.Now()
	cfg.Now = func() time.Time { return now }

	mem := &netpath.CarrierMemory{}
	mem.SetQUICBlocked(cfg.Network, true, now)
	ok := earlyQ{&earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}}
	rememberIn(mem, cfg, ok, false)
	if !mem.QUICBlocked(cfg.Network, now) {
		t.Fatal("an early Q cleared the QUIC-blocked mark before its handshake completed")
	}
	close(ok.verified)
	deadline := time.Now().Add(time.Second)
	for mem.QUICBlocked(cfg.Network, now) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if mem.QUICBlocked(cfg.Network, now) {
		t.Fatal("the completed handshake did not clear the QUIC-blocked mark")
	}

	// Fix-check D: a slow handshake (past quicGrace) is not a blocked one; a connection that dies before it is.
	stuck := earlyQ{&earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}}
	rememberIn(mem, cfg, stuck, false)
	time.Sleep(quicGrace + 300*time.Millisecond)
	if mem.QUICBlocked(cfg.Network, now) {
		t.Fatal("an early Q still in a slow handshake marked QUIC blocked")
	}
	_ = stuck.Close()
	deadline = time.Now().Add(time.Second)
	for !mem.QUICBlocked(cfg.Network, now) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !mem.QUICBlocked(cfg.Network, now) {
		t.Fatal("an early Q that died before its handshake did not mark QUIC blocked")
	}
}

// Review NIT: a UDP send that spends the last flow ID ends the session without deadlocking (NextFlowID runs under
// the UDP mux's lock, and ending the session closes the mux).
func TestUDPSpentFlowIDsNoDeadlock(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	s, ctrl := startSession(t, Config{Link: link}, c)
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	s.nextFlow.Store(rome.MaxFlowID)
	u, err := s.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = u.Send([]byte("q"), "198.51.100.9:53"); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a UDP send that spent the flow IDs deadlocked")
	}
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("spent flow IDs did not end the session")
	}
}

// Review NIT: a long GOAWAY 4 retry_after gives way to a path change (the new path is not the server's maintenance).
func TestGoAwayRetryAfterYieldsToPathChange(t *testing.T) {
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
	if _, err := ctrl.downW.Write(rome.AppendGoAway(nil, rome.GoAwayMaintenance, 60_000)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	s.Reconnect(ReconnectPathChange)
	select {
	case c := <-second.opened:
		answer(c, http.StatusOK)
	case <-time.After(3 * time.Second):
		t.Fatal("a path change waited out a 60 s retry_after")
	}
}

// Review B follow-up (E1 race): Close's FIN on the session stream never overlaps the control writer's blocked write.
func TestCloseFinDoesNotOverlapControlWrite(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	withFakeDial(t, c)
	s := New(Config{Link: link})
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-c.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	s.Check() // a PING the server never reads: the writer blocks in Write
	time.Sleep(100 * time.Millisecond)
	_ = s.Close()
	time.Sleep(100 * time.Millisecond)
	if ctrl.overlapped.Load() {
		t.Fatal("Close's CloseWrite ran during a control write")
	}
}

// heardQ is an early carrier Q whose server is heard when heard closes.
type heardQ struct {
	earlyQ
	heard chan struct{}
}

func (q heardQ) Heard() <-chan struct{} { return q.heard }

// Fix-check D, option (b): an early Q wins the race at once, answered or not (its login goes in 0-RTT), and T
// never dials; the session falls back to T for a silent one (TestEarlyBlackHoleFallsBackToT).
func TestRaceEarlyQWinsAtOnce(t *testing.T) {
	for _, answered := range []bool{false, true} {
		saved, savedMemory := dialers, carrierMemory
		carrierMemory = &netpath.CarrierMemory{}
		var mu sync.Mutex
		var q heardQ
		tDialed := false
		dialers = map[CarrierKind]DialFunc{
			CarrierQ: func(context.Context, *Config, CarrierKind, netip.AddrPort, tls.ClientSessionCache, *EarlyState) (Carrier, error) {
				mu.Lock()
				defer mu.Unlock()
				q = heardQ{earlyQ{&earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}}, make(chan struct{})}
				if answered {
					go func() { time.Sleep(50 * time.Millisecond); close(q.heard) }()
				}
				return q, nil
			},
			CarrierT: func(context.Context, *Config, CarrierKind, netip.AddrPort, tls.ClientSessionCache, *EarlyState) (Carrier, error) {
				mu.Lock()
				tDialed = true
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
				return &raceCarrier{fakeCarrier: *newFakeCarrier(), kind: CarrierT}, nil
			},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		c, err := dialRace(ctx, raceConfig(raceA), nil, &EarlyState{})
		cancel()
		dialers, carrierMemory = saved, savedMemory
		if err != nil {
			t.Fatalf("answered %v: %v", answered, err)
		}
		mu.Lock()
		td := tDialed
		mu.Unlock()
		if c.Kind() != CarrierQ || td {
			t.Fatalf("answered %v: winner %v (want q), T dialed %v", answered, c.Kind(), td)
		}
		_ = c.Close()
	}
}

// Fix-check G: an install in end's window (after end took the attachment, before it cancelled the session) is
// refused and its connection closed, not published and leaked.
func TestInstallDuringEndRefused(t *testing.T) {
	link, _ := testLink(t)
	s := New(Config{Link: link})
	c := newFakeCarrier()
	a := &attachment{s: s, c: c, dead: make(chan struct{}), ctrlq: make(chan []byte, ctrlQueue)}
	installed := true
	endHook = func() { installed = s.install(a) }
	t.Cleanup(func() { endHook = nil })
	_ = s.Close()
	if installed {
		t.Fatal("install in end's window published the attachment")
	}
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("the attachment installed in end's window was leaked")
	}
}

// Fix-check B: re-attaching with a resumable UDP flow queues its ROME_UDP_OPEN: run does not wait on a stalled
// session stream.
func TestUDPReattachDoesNotBlockOnStream(t *testing.T) {
	m := newUDPFlows(time.Now)
	m.attach(&fakeAttachment{kind: CarrierT})
	u, err := m.open()
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Send([]byte("x"), "198.51.100.7:53"); err != nil {
		t.Fatal(err)
	}
	m.detach()
	link, _ := testLink(t)
	s := New(Config{Link: link})
	t.Cleanup(func() { _ = s.Close() })
	ctrl := newFakeStream(nil) // nobody reads its uplink: a write blocks
	a := &attachment{s: s, c: newFakeCarrier(), ctrl: ctrl, resumed: true, dead: make(chan struct{}),
		ctrlq: make(chan []byte, ctrlQueue)}
	done := make(chan struct{})
	go func() { m.attach(a); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		a.kill()
		_ = ctrl.upR.Close()
		t.Fatal("re-attaching a UDP flow waited on the stalled session stream")
	}
	if len(a.ctrlq) != 1 {
		t.Fatalf("%d capsule batches queued, want the reopen", len(a.ctrlq))
	}
}

// Fix-check B: a FLOW_ACK the full control queue refused stays due and goes out on the next round.
func TestDroppedFlowAckResent(t *testing.T) {
	s, f, a, _ := reviewFlow(t)
	f.mu.Lock()
	f.recv = 1000
	f.mu.Unlock()
	for len(a.ctrlq) < cap(a.ctrlq) {
		a.ctrlq <- nil
	}
	s.sendAcks(a) // refused: the queue is full
	for len(a.ctrlq) > 0 {
		<-a.ctrlq
	}
	s.sendAcks(a)
	if len(a.ctrlq) != 1 {
		t.Fatal("the FLOW_ACK the full queue refused was never sent again")
	}
}

// blockingBody is a response body whose Close waits (x/net/http2's RST_STREAM behind a blocked TCP write holds it).
type blockingBody struct {
	io.Reader
	release chan struct{}
}

func (b blockingBody) Close() error { <-b.release; return nil }

// Fix-check NIT (Reset hardening, 00639b70): carrier T's Reset cancels the request first and never waits on the
// response body's close.
func TestCarrierTResetDoesNotWaitOnBody(t *testing.T) {
	_, w := io.Pipe()
	body := newLazyBody()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	body.set(blockingBody{release: release})
	cancelled := make(chan struct{})
	s := &tStream{w: w, body: body, cancel: func() { close(cancelled) }}
	done := make(chan struct{})
	go func() { s.Reset(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Reset waited on the response body's close")
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("Reset did not cancel the request")
	}
}

// Fix-check I: install drops a reconnect queued for the connection already gone, not one the new attachment's own
// GOAWAY queued before install.
func TestInstallKeepsOwnGoAway(t *testing.T) {
	link, _ := testLink(t)
	s := New(Config{Link: link})
	t.Cleanup(func() { _ = s.Close() })
	a := &attachment{s: s, c: newFakeCarrier(), ctrl: newFakeStream(nil), dead: make(chan struct{}),
		ctrlq: make(chan []byte, ctrlQueue)}
	a.requestReconnect(ReconnectGoAway) // readCapsules, before install
	if !s.install(a) {
		t.Fatal("install refused")
	}
	select {
	case r := <-s.reconnect:
		if r != ReconnectGoAway {
			t.Fatalf("reconnect %v, want the GOAWAY", r)
		}
	default:
		t.Fatal("install dropped the new attachment's own GOAWAY")
	}
}

// Fix-check NIT: GOAWAY 4's retry_after is capped at maxRetryAfter for any value, a varint-sized one included.
func TestGoAwayRetryAfterCapped(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	s, ctrl := startSession(t, Config{Link: link}, c)
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	s.mu.Lock()
	a := s.att
	s.mu.Unlock()
	if _, err := ctrl.downW.Write(rome.AppendGoAway(nil, rome.GoAwayMaintenance, 1<<61)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for a.retryAfter.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := time.Duration(a.retryAfter.Load()); got != maxRetryAfter {
		t.Fatalf("retry_after 2^61 ms waits %v, want %v", got, maxRetryAfter)
	}
	for _, c := range []struct {
		ms   uint64
		want time.Duration
	}{{0, 0}, {1500, 1500 * time.Millisecond}, {300_000, maxRetryAfter}, {1<<62 - 1, maxRetryAfter}} {
		if got := retryAfterDelay(c.ms); got != c.want {
			t.Errorf("retryAfterDelay(%d) = %v, want %v", c.ms, got, c.want)
		}
	}
}

// Fix-check D, option (b): Start over a UDP black hole. The early Q wins and sends its 0-RTT login, the server never
// answers it within T's head start: the ticket goes back to the store, the Q connection is closed, and Start
// succeeds on carrier T.
func TestEarlyBlackHoleFallsBackToT(t *testing.T) {
	link, _ := testLink(t)
	q := heardQ{earlyQ{&earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}}, make(chan struct{})}
	tc := newFakeCarrier()
	var mu sync.Mutex
	var orders [][]CarrierKind
	saved := dialRace
	dialRace = func(_ context.Context, cfg *Config, _ tls.ClientSessionCache, early *EarlyState) (Carrier, error) {
		mu.Lock()
		defer mu.Unlock()
		orders = append(orders, cfg.Order)
		if len(orders) == 1 {
			return q, nil
		}
		return tc, nil
	}
	t.Cleanup(func() { dialRace = saved })
	store := &earlyTickets{recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("t")}}}
	s := New(Config{Link: link, Tickets: store, AllowEarly: true})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	early := <-q.opened // the 0-RTT login, never answered
	if a, err := rome.ParseAuthorization(early.req.Header.Get("Authorization")); err != nil || !a.Early() {
		t.Fatalf("the early Q's login was not sent in 0-RTT: %+v, %v", a, err)
	}
	var ctrl *fakeStream
	select {
	case ctrl = <-tc.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no fallback to carrier T")
	}
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	waitInstalled(t, s)
	if st := s.Stats(); st.Carrier != CarrierT {
		t.Fatalf("carrier %v, want t", st.Carrier)
	}
	select {
	case <-q.Done():
	default:
		t.Fatal("the silent Q connection was left open")
	}
	store.mu.Lock()
	put := store.put
	store.mu.Unlock()
	if len(put) != 1 || string(put[0].Ticket) != "t" {
		t.Fatalf("tickets put back %v, want the unanswered one", put)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(orders) != 2 || len(orders[1]) != 1 || orders[1][0] != CarrierT {
		t.Fatalf("dial orders %v, want the fallback on T alone", orders)
	}
}

// Fix-check D with a Q-only order (R18 recovery bug): a silent early Q is followed by Q again, without 0-RTT, and
// never by carrier T, which the order leaves out.
func TestEarlyBlackHoleQOnlyStaysOnQ(t *testing.T) {
	link, _ := testLink(t)
	q := heardQ{earlyQ{&earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}}, make(chan struct{})}
	q2 := newFakeCarrier()
	type dial struct {
		order []CarrierKind
		early bool
	}
	var mu sync.Mutex
	var dials []dial
	saved := dialRace
	dialRace = func(_ context.Context, cfg *Config, _ tls.ClientSessionCache, early *EarlyState) (Carrier, error) {
		mu.Lock()
		defer mu.Unlock()
		dials = append(dials, dial{carrierOrder(cfg), early != nil})
		if len(dials) == 1 {
			return q, nil
		}
		return q2, nil
	}
	t.Cleanup(func() { dialRace = saved })
	store := &earlyTickets{recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("t")}}}
	s := New(Config{Link: link, Tickets: store, AllowEarly: true, Order: []CarrierKind{CarrierQ}})
	defer s.Close()
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	<-q.opened // the 0-RTT login, never answered
	var ctrl *fakeStream
	select {
	case ctrl = <-q2.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no second attach after the silent early Q")
	}
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dials) != 2 || len(dials[1].order) != 1 || dials[1].order[0] != CarrierQ || dials[1].early {
		t.Fatalf("dials %+v, want the second on Q alone without 0-RTT", dials)
	}
}
