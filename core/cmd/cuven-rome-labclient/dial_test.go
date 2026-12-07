package main

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/yujielab/cuven-vpn/core/rome"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type fakeConn struct {
	closed atomic.Bool
	openFn func(*http.Request) (*stream, error)
}

func (f *fakeConn) open(_ context.Context, req *http.Request) (*stream, error) {
	if f.openFn != nil {
		return f.openFn(req)
	}
	return nil, errors.New("fake")
}
func (*fakeConn) state() tls.ConnectionState { return tls.ConnectionState{} }
func (*fakeConn) exporter() rome.Exporter    { return nil }
func (*fakeConn) complete() <-chan struct{}  { return nil }
func (*fakeConn) used0RTT() bool             { return false }
func (*fakeConn) carrier() string            { return "fake" }
func (f *fakeConn) close()                   { f.closed.Store(true) }

// TestRaceDialLoserFails is -carrier auto with UDP blocked (the fieldlab's continuity cell 2): carrier T wins and
// carrier Q fails afterwards. dialQ's failure is a nil *qConn in a non-nil conn; closing it crashed the client.
func TestRaceDialLoserFails(t *testing.T) {
	failed := make(chan struct{})
	q := func() (conn, error) {
		defer close(failed)
		time.Sleep(50 * time.Millisecond)
		var none *qConn
		return none, errors.New("no answer")
	}
	won := &fakeConn{}
	c, err := raceDial(q, func() (conn, error) { return won, nil }, time.Millisecond)
	if err != nil || c != conn(won) {
		t.Fatalf("got %v, %v", c, err)
	}
	<-failed
	time.Sleep(50 * time.Millisecond) // the loser's result is handled on another goroutine: a panic there ends the test binary
	if won.closed.Load() {
		t.Fatal("the winner was closed")
	}
}

// TestRaceDialLoserConnects: a connection that arrives after the winner is closed.
func TestRaceDialLoserConnects(t *testing.T) {
	late := &fakeConn{}
	q := func() (conn, error) {
		time.Sleep(50 * time.Millisecond)
		return late, nil
	}
	won := &fakeConn{}
	if c, err := raceDial(q, func() (conn, error) { return won, nil }, time.Millisecond); err != nil || c != conn(won) {
		t.Fatalf("got %v, %v", c, err)
	}
	for range 100 {
		if late.closed.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the late connection was not closed")
}

// TestRaceDialBothFail returns the last error once both failed, without waiting for the timer.
func TestRaceDialBothFail(t *testing.T) {
	fail := func() (conn, error) { var none *tConn; return none, errors.New("refused") }
	start := time.Now()
	if c, err := raceDial(fail, fail, time.Minute); err == nil || c != nil {
		t.Fatalf("got %v, %v", c, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("waited for the fallback timer")
	}
}
