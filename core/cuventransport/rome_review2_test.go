package cuventransport

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// newTestFlow is a flow of a bare session on connection conn, with dest as its destination.
func newTestFlow(t *testing.T, conn *romeConn, dest net.Conn) (*romeTCPFlow, *romeSession) {
	t.Helper()
	srv := &RomeServer{budget: &romeBudget{limit: 1 << 30}}
	srv.opts.ResumeBuffer = 1 << 20
	sess := &romeSession{srv: srv, conn: conn, done: make(chan struct{}), ackNow: make(chan struct{}, 1),
		budget: &romeBudget{limit: 1 << 30}, tcp: map[uint64]*romeTCPFlow{}}
	f := newRomeTCPFlow(sess, 1, "example.test:443", dest)
	sess.tcp[1] = f
	sess.flows = 1
	return f, sess
}

// The sweep after a resume (§8.2) leaves a flow whose re-request is being attached, and a swept flow refuses to
// attach.
func TestRomeSweepSparesAttaching(t *testing.T) {
	conn := &romeConn{}
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	f, sess := newTestFlow(t, conn, a)
	if _, ok := f.resumePoint(0); !ok { // a request is between resumePoint and its attach
		t.Fatal("resumePoint refused")
	}
	sess.sweepUnresumed([]*romeTCPFlow{f})
	f.mu.Lock()
	swept, done := f.swept, f.done
	f.mu.Unlock()
	if swept || done {
		t.Fatal("the sweep closed a flow being attached")
	}
	f.attachDone()
	sess.sweepUnresumed([]*romeTCPFlow{f})
	f.mu.Lock()
	swept, done = f.swept, f.done
	f.mu.Unlock()
	if !swept || !done {
		t.Fatalf("an unattached flow survived the sweep (swept %v, done %v)", swept, done)
	}
	if _, ok := f.resumePoint(0); ok {
		t.Fatal("a swept flow accepted a resume")
	}
}

// slowConn is a destination whose writes wait for release.
type slowConn struct {
	net.Conn
	mu      sync.Mutex
	got     bytes.Buffer
	release chan struct{}
	writing chan struct{}
	once    sync.Once
}

func (c *slowConn) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.writing); <-c.release }) // the first write waits
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.got.Write(b)
}

func (c *slowConn) Close() error { return nil }

// A re-request while the uplink is blocked writing to a slow destination (§6.5): the reported offset covers the bytes
// being written, bytes the old stream yields afterwards are not written (the client sends them again), and the
// destination gets every byte once, in order.
func TestRomeUplinkOnceAcrossResume(t *testing.T) {
	dest := &slowConn{release: make(chan struct{}), writing: make(chan struct{})}
	f, _ := newTestFlow(t, &romeConn{}, dest)
	f.mu.Lock()
	f.destEnd = 0
	f.mu.Unlock()
	attach := func() (*romeFlowStream, *io.PipeWriter) {
		if _, ok := f.resumePoint(0); !ok {
			t.Fatal("resumePoint refused")
		}
		st := &romeFlowStream{w: io.Discard, halfClose: true, end: func(bool) {}, ended: make(chan struct{})}
		if _, ok := f.attach(st, 0); !ok {
			t.Fatal("attach refused")
		}
		f.attachDone()
		r, w := io.Pipe()
		go f.uplink(st, r)
		return st, w
	}
	_, w1 := attach()
	if _, err := w1.Write([]byte("AAAA")); err != nil { // read by the uplink, which then blocks on the destination
		t.Fatal(err)
	}
	<-dest.writing
	recv, ok := f.resumePoint(0) // the client re-requests the flow on a new connection
	if !ok || recv != 4 {
		t.Fatalf("the resume reports %d, want 4 (the bytes being written)", recv)
	}
	f.attachDone()
	go func() { _, _ = w1.Write([]byte("BB")) }() // the old stream yields more after the offset was taken
	close(dest.release)
	_, w2 := attach()
	if _, err := w2.Write([]byte("CC")); err != nil { // the client resends from offset 4
		t.Fatal(err)
	}
	_ = w2.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		dest.mu.Lock()
		got := dest.got.String()
		dest.mu.Unlock()
		if got == "AAAACC" {
			break
		}
		if time.Now().After(deadline) || len(got) > 6 {
			t.Fatalf("the destination got %q, want %q", got, "AAAACC")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = w1.Close()
}

// Turbo off, on again as the interval ends, off again: one change back to the default sender, made once, and no
// retries between.
func TestRomeTurboToggleOneRestore(t *testing.T) {
	interval := quic.CongestionControlInterval
	quic.CongestionControlInterval = 400 * time.Millisecond
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	var calls, made atomic.Int32
	saved := romeChangeSender
	romeChangeSender = func(c *quic.Conn, ctrl congestion.Controller) error {
		err := saved(c, ctrl)
		calls.Add(1)
		if err == nil {
			made.Add(1)
		}
		return err
	}
	t.Cleanup(func() { romeChangeSender = saved })
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, TurboMaxRate: 10 << 20}, u.line("turbo=2000000"))
	session, capsules, _, _, _ := openSessionQ(t, f.dialQ(t), u)
	ask := func(mode uint64) {
		t.Helper()
		if _, err := session.Write(rome.AppendCC(nil, rome.CC{Mode: mode, Rate: 5_000_000})); err != nil {
			t.Fatal(err)
		}
		typ, value := readCapsule(t, capsules)
		if cc, err := rome.ParseCC(value); typ != rome.CapsuleCC || err != nil || cc.Mode != mode {
			t.Fatalf("mode %d: %#x %+v %v", mode, typ, cc, err)
		}
	}
	start := time.Now()
	ask(rome.ModeTurbo)
	time.Sleep(50 * time.Millisecond)
	ask(rome.ModeDefault) // refused by the fork: waits for the interval
	time.Sleep(time.Until(start.Add(410 * time.Millisecond)))
	ask(rome.ModeTurbo) // the interval since the first install has passed
	ask(rome.ModeDefault)
	time.Sleep(time.Until(start.Add(1500 * time.Millisecond)))
	if c, m := calls.Load(), made.Load(); m != 1 || c > 4 {
		t.Fatalf("%d attempts to restore the default sender, %d made; want one made, no retries", c, m)
	}
}

// A second turbo request while turbo runs is answered with the running grant (the fork refuses a new controller
// within its interval, and the running one stays).
func TestRomeSecondTurboRequest(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, TurboMaxRate: 10 << 20}, u.line("turbo=2000000"))
	session, capsules, _, _, _ := openSessionQ(t, f.dialQ(t), u)
	for i, rate := range []uint64{1_000_000, 1_500_000} {
		if _, err := session.Write(rome.AppendCC(nil, rome.CC{Mode: rome.ModeTurbo, Rate: rate})); err != nil {
			t.Fatal(err)
		}
		typ, value := readCapsule(t, capsules)
		cc, err := rome.ParseCC(value)
		if typ != rome.CapsuleCC || err != nil || cc.Mode != rome.ModeTurbo || cc.Rate != 1_000_000 {
			t.Fatalf("request %d: %#x %+v %v", i, typ, cc, err)
		}
		if i == 1 && cc.Reason != rome.CCPolicy {
			t.Fatalf("the second request's reason %d, want policy", cc.Reason)
		}
	}
}
