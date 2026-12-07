package romeclient

import (
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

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
	if err := <-started; err == nil {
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
