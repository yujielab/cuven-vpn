package cuventransport

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The resume buffers of a session's flows, and of all sessions, have bounds: a flow on a live stream that would go
// over one stops being resumable and gives its bytes back; a detached flow keeps what it reads; every byte taken is
// given back when the client acknowledges it or the flow ends.
func TestRomeResumeBudgets(t *testing.T) {
	newFlow := func(sessLimit, srvLimit int64) (*romeTCPFlow, *romeSession) {
		srv := &RomeServer{budget: &romeBudget{limit: srvLimit}}
		sess := &romeSession{srv: srv, budget: &romeBudget{limit: sessLimit}, tcp: map[uint64]*romeTCPFlow{}}
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		f := &romeTCPFlow{id: 1, sess: sess, dest: a, limit: 1000, resumable: true}
		f.cond = sync.NewCond(&f.mu)
		f.out = &romeFlowStream{ended: make(chan struct{})}
		return f, sess
	}
	// read stands for the pump's read of n bytes into the flow's resume buffer.
	read := func(f *romeTCPFlow, n int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for i := range n {
			f.chunks.space(false)[i] = byte(f.read) + byte(i)
		}
		f.read += uint64(n)
		f.keepLocked(n)
	}

	f, sess := newFlow(100, 1000)
	read(f, 60)
	if f.chunks.n != 60 || sess.budget.used.Load() != 60 || sess.srv.budget.used.Load() != 60 {
		t.Fatalf("buffered %d, session %d, server %d", f.chunks.n, sess.budget.used.Load(), sess.srv.budget.used.Load())
	}
	read(f, 60) // 120 > the session's 100
	if f.resumable || f.chunks.n != 0 || sess.budget.used.Load() != 0 || sess.srv.budget.used.Load() != 0 {
		t.Fatalf("over the session bound: resumable %v, session %d, server %d", f.resumable, sess.budget.used.Load(), sess.srv.budget.used.Load())
	}

	f, sess = newFlow(1000, 100) // the server's bound binds
	read(f, 60)
	read(f, 60)
	if f.resumable || sess.budget.used.Load() != 0 || sess.srv.budget.used.Load() != 0 {
		t.Fatalf("over the server bound: resumable %v, session %d, server %d", f.resumable, sess.budget.used.Load(), sess.srv.budget.used.Load())
	}

	f, sess = newFlow(100, 1000) // detached: kept past the bound, no more room
	f.out = nil
	read(f, 60)
	read(f, 60)
	if !f.resumable || f.chunks.n != 120 || sess.bufferRoom() {
		t.Fatalf("detached: resumable %v, buffered %d, room %v", f.resumable, f.chunks.n, sess.bufferRoom())
	}
	f.ack(50)
	if f.chunks.n != 70 || sess.budget.used.Load() != 70 || sess.srv.budget.used.Load() != 70 {
		t.Fatalf("after an acknowledgement: buffered %d, session %d", f.chunks.n, sess.budget.used.Load())
	}
	if got := f.chunks.bytes(); len(got) != 70 || got[0] != byte(50) || got[69] != byte(60)+byte(59) {
		t.Fatalf("kept bytes %d, from %d to %d", len(got), got[0], got[len(got)-1])
	}
	f.end(true)
	if sess.budget.used.Load() != 0 || sess.srv.budget.used.Load() != 0 {
		t.Fatalf("after the end: session %d, server %d", sess.budget.used.Load(), sess.srv.budget.used.Load())
	}
}

// romeChunks keeps bytes across its pooled buffers in order, small and bulk ones mixed (bulkread-relay), trims from
// the front, and never returns the buffer the pump may be reading into.
func TestRomeChunks(t *testing.T) {
	var c romeChunks
	var want []byte
	next := byte(0)
	bulk := false
	add := func(n int) {
		room := c.space(bulk)
		if len(room) < n {
			n = len(room)
		}
		for i := range n {
			room[i] = next
			want = append(want, next)
			next++
		}
		c.grow(n)
	}
	for i, n := range []int{1000, 30000, 5000, 40000, 100, 32768, 7, 200000, 90000, 3} {
		bulk = i >= 7 && i != 8
		for n > 0 {
			before := len(want)
			add(n)
			n -= len(want) - before
		}
	}
	if c.n != len(want) || string(c.bytes()) != string(want) {
		t.Fatalf("kept %d bytes, want %d", c.n, len(want))
	}
	sizes := map[int]int{}
	for _, bp := range c.list {
		sizes[cap(*bp)]++
	}
	if len(sizes) != 2 || sizes[romeCopyBuffer] == 0 || sizes[romeBulkBuffer] == 0 {
		t.Fatalf("buffer sizes %v, want both %d and %d", sizes, romeCopyBuffer, romeBulkBuffer)
	}
	for _, n := range []int{10, 1000, 31000, 70000, 150000} {
		c.trim(n)
		want = want[n:]
		if c.n != len(want) || string(c.bytes()) != string(want) {
			t.Fatalf("after trimming %d: kept %d, want %d", n, c.n, len(want))
		}
	}
	last := c.list[len(c.list)-1]
	c.trim(len(want))
	if c.n != 0 || len(c.bytes()) != 0 || len(c.list) != 1 || c.list[0] != last {
		t.Fatalf("trimmed to nothing: %d kept, %d buffers, last kept %v", c.n, len(c.list), c.list[0] == last)
	}
	add(10)
	if string(c.bytes()) != string([]byte{next - 10, next - 9, next - 8, next - 7, next - 6, next - 5, next - 4, next - 3, next - 2, next - 1}) {
		t.Fatalf("after reuse: %v", c.bytes())
	}
	c.drop()
	if c.n != 0 || c.list != nil {
		t.Fatal("drop kept something")
	}
	for range 64 { // what went back to the pool is at its full length for the pool's other users
		if bp := romeBuffers.Get().(*[]byte); len(*bp) != romeCopyBuffer {
			t.Fatalf("a pooled buffer of %d bytes", len(*bp))
		}
	}
}

// A finished flow whose client never sends its last ROME_FLOW_ACK (session B's lab client defect) no longer holds a
// slot of the user's flow limit, and is forgotten once its connection outlived the linger.
func TestRomeFinishedFlowFreesSlot(t *testing.T) {
	closed := make(chan struct{}, 4)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("hello"))
				c.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, c) // until the client's FIN
				closed <- struct{}{}
			}()
		}
	}()
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second, finishLinger: 300 * time.Millisecond}, u.line("flows=1"))
	c := f.dialQ(t)
	_, _, auth, _, _ := openSessionQ(t, c, u)
	req := flowRequest(ln.Addr().String(), auth)
	req.Header.Set(rome.HeaderFlow, "1")
	flow, rsp := c.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow 1: %d", rsp.StatusCode)
	}
	if got, err := io.ReadAll(flow); err != nil || string(got) != "hello" {
		t.Fatalf("flow 1 read %q %v", got, err)
	}
	_ = flow.Close() // the client's FIN; it never acknowledges the five bytes
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the destination did not see the end")
	}
	// The one slot is free again: a second flow opens instead of 429. The relay frees it on the flow's own goroutine
	// once both directions have ended, which can be just after the client sees the end, so a request at once may
	// still get 429; the client asks again with a new flow ID, as romeclient does (NextFlowID) and as ROME-v1 §6.1
	// requires (a refused request's ID counts as used).
	var rsp2 *http.Response
	for id, deadline := 2, time.Now().Add(3*time.Second); ; id++ {
		req2 := flowRequest(ln.Addr().String(), auth)
		req2.Header.Set(rome.HeaderFlow, strconv.Itoa(id))
		_, rsp2 = c.request(t, req2)
		if rsp2.StatusCode == http.StatusOK || time.Now().After(deadline) {
			break
		}
		if rsp2.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("flow %d while the slot frees: %d %s, want 429 or 200", id, rsp2.StatusCode,
				rsp2.Header.Get("Proxy-Status"))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rsp2.StatusCode != http.StatusOK {
		t.Fatalf("flow 2: %d %s, want 200", rsp2.StatusCode, rsp2.Header.Get("Proxy-Status"))
	}
	// The connection outlived the linger: flow 1 is forgotten and its buffer given back.
	time.Sleep(600 * time.Millisecond)
	f.server.mu.Lock()
	var sess *romeSession
	for _, s := range f.server.sessions {
		sess = s
	}
	f.server.mu.Unlock()
	sess.mu.Lock()
	_, kept := sess.tcp[1]
	sess.mu.Unlock()
	if kept {
		t.Fatal("flow 1 still kept after the linger")
	}
}

// Rome's connections get Rome's default sender at admission when the relay's -quic-cc differs: bbr1 by default.
func TestRomeDefaultSender(t *testing.T) {
	var installed atomic.Int32
	count := func(c *quic.Conn, ctrl congestion.Controller) error {
		installed.Add(1)
		return romeSetSender(c, ctrl)
	}
	for _, tc := range []struct {
		sender string
		want   int32
	}{
		{"", 1},        // bbr1 on a relay whose -quic-cc is newreno (the fixture's)
		{"newreno", 0}, // the relay's sender already
	} {
		installed.Store(0)
		u := newRomeUserKey(t)
		f := startRomeRelay(t, RomeOptions{AllowPrivate: true, QUICSender: tc.sender, setSender: count}, u.line(""))
		openSessionQ(t, f.dialQ(t), u)
		if n := installed.Load(); n != tc.want {
			t.Fatalf("sender %q: installed %d times, want %d", tc.sender, n, tc.want)
		}
	}
}

// defaultCC is romecc's sender for -rome-quic-cc, with the experiment switches in force when it is made.
func TestRomeDefaultCCLossTol(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	s := &RomeServer{opts: RomeOptions{QUICSender: romecc.LossTol}}
	if _, ok := s.defaultCC().(*losstol.BBR1); !ok {
		t.Fatalf("losstol: %T, want *losstol.BBR1", s.defaultCC())
	}
	s.opts.QUICSender, s.bbr = romecc.BBR1, true
	exp.Set("builtin=off") // cc-rttconfirm and cc-drain are built in
	if !s.relayHasDefault() {
		t.Fatal("bbr1 on a bbr relay: want the relay's own sender kept")
	}
	exp.Set("cc-rttconfirm")
	if s.relayHasDefault() {
		t.Fatal("bbr1 with cc-rttconfirm: the relay's BBRv1 is not Rome's")
	}
	if _, err := NewRomeServer(RomeOptions{QUICSender: "brutal"}); err == nil {
		t.Fatal("NewRomeServer took the sender brutal")
	}
}

// Turbo switched off within the fork's interval since it began: the answer comes at once, and the default sender comes
// back when the interval ends.
func TestRomeTurboOffSoon(t *testing.T) {
	interval := quic.CongestionControlInterval
	quic.CongestionControlInterval = 300 * time.Millisecond
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	changes := make(chan error, 8)
	saved := romeChangeSender
	romeChangeSender = func(c *quic.Conn, ctrl congestion.Controller) error {
		err := saved(c, ctrl)
		changes <- err
		return err
	}
	t.Cleanup(func() { romeChangeSender = saved })
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, TurboMaxRate: 10 << 20}, u.line("turbo=2000000"))
	session, capsules, _, _, _ := openSessionQ(t, f.dialQ(t), u)
	for _, mode := range []uint64{rome.ModeTurbo, rome.ModeDefault} {
		if _, err := session.Write(rome.AppendCC(nil, rome.CC{Mode: mode, Rate: 5_000_000})); err != nil {
			t.Fatal(err)
		}
		typ, value := readCapsule(t, capsules)
		if cc, err := rome.ParseCC(value); typ != rome.CapsuleCC || err != nil || cc.Mode != mode {
			t.Fatalf("mode %d: %#x %+v %v", mode, typ, cc, err)
		}
	}
	for i, want := range []error{quic.ErrCongestionControlTooSoon, nil} {
		select {
		case err := <-changes:
			if !errors.Is(err, want) {
				t.Fatalf("change %d: %v, want %v", i, err, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("change %d did not happen", i)
		}
	}
}

// After a resume, the flows the client does not re-request close at the end of the grace (§8.2): a finished flow
// whose last ROME_FLOW_ACK was lost with the old connection, and an open flow.
func TestRomeUnresumedFlowsClose(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 600 * time.Millisecond,
		resumeMinWait: 300 * time.Millisecond, finishLinger: time.Hour}, u.line(""))
	c1 := f.dialQ(t)
	_, _, auth1, ticket, _ := openSessionQ(t, c1, u)
	finished := flowRequest(helloSource(t), auth1)
	finished.Header.Set(rome.HeaderFlow, "3")
	flow, rsp := c1.request(t, finished)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	if got, err := io.ReadAll(flow); err != nil || string(got) != "hello" {
		t.Fatalf("downlink %q %v", got, err)
	}
	_ = flow.Close() // both ways ended; no acknowledgement follows
	open := flowRequest(echoTCP(t), auth1)
	open.Header.Set(rome.HeaderFlow, "5")
	if _, rsp := c1.request(t, open); rsp.StatusCode != http.StatusOK {
		t.Fatalf("open flow %d", rsp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if n := resumableFlows(f.server); n != 2 {
		t.Fatalf("%d flows before the move, want 2", n)
	}
	_ = c1.conn.CloseWithError(0x1, "lost")
	time.Sleep(100 * time.Millisecond)
	c2 := f.dialQ(t)
	auth2 := ticketValue(t, c2, ticket)
	if _, rsp := c2.request(t, sessionRequest(auth2)); rsp.StatusCode != http.StatusOK || rsp.Header.Get(rome.HeaderResumed) != "?1" {
		t.Fatalf("session resume: %d", rsp.StatusCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for resumableFlows(f.server) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d flows not re-requested are still kept", resumableFlows(f.server))
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.server.mu.Lock()
	for _, s := range f.server.sessions {
		if used := s.budget.used.Load(); used != 0 {
			t.Errorf("session budget still holds %d bytes", used)
		}
	}
	f.server.mu.Unlock()
}

// Turbo switched off shortly before the fork's interval since it began ends: the default sender comes back when the
// interval ends, not an interval after the refusal.
func TestRomeTurboOffNearTheInterval(t *testing.T) {
	interval := quic.CongestionControlInterval
	quic.CongestionControlInterval = time.Second
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	type change struct {
		at  time.Time
		err error
	}
	changes := make(chan change, 8)
	saved := romeChangeSender
	romeChangeSender = func(c *quic.Conn, ctrl congestion.Controller) error {
		err := saved(c, ctrl)
		changes <- change{time.Now(), err}
		return err
	}
	t.Cleanup(func() { romeChangeSender = saved })
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, TurboMaxRate: 10 << 20}, u.line("turbo=2000000"))
	session, capsules, _, _, _ := openSessionQ(t, f.dialQ(t), u)
	var granted time.Time
	for i, mode := range []uint64{rome.ModeTurbo, rome.ModeDefault} {
		if i == 1 {
			time.Sleep(700 * time.Millisecond)
		}
		if _, err := session.Write(rome.AppendCC(nil, rome.CC{Mode: mode, Rate: 5_000_000})); err != nil {
			t.Fatal(err)
		}
		typ, value := readCapsule(t, capsules)
		if cc, err := rome.ParseCC(value); typ != rome.CapsuleCC || err != nil || cc.Mode != mode {
			t.Fatalf("mode %d: %#x %+v %v", mode, typ, cc, err)
		}
		if i == 0 {
			granted = time.Now()
		}
	}
	for i := range 2 {
		select {
		case c := <-changes:
			if i == 1 {
				if c.err != nil {
					t.Fatalf("the default sender came back with %v", c.err)
				}
				if late := c.at.Sub(granted); late > 1400*time.Millisecond {
					t.Fatalf("the default sender came back %v after turbo began, want about the 1 s interval", late)
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("change %d did not happen", i)
		}
	}
}
