package cuventransport

import (
	"net"
	"testing"
	"time"
)

// TestRomeResumeDoesNotWaitForADeadConnection moves a session away from a connection that no longer takes writes,
// as a carrier T connection whose path stopped (the fieldlab's continuity cell 1): the move must not wait for the
// ROME_GOAWAY to the old connection, and the old connection is closed once the capsule had its chance, which ends
// the write blocked on it.
func TestRomeResumeDoesNotWaitForADeadConnection(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second}, u.line(""))
	near, far := net.Pipe() // nobody reads far: a write to near blocks until near closes
	defer far.Close()
	old := &romeConn{carrier: romeT, netConn: near}
	sess := newRomeSession(f.server, nil, old)
	defer sess.close()
	wrote := make(chan error, 1)
	sess.mu.Lock()
	sess.control = &romeControl{write: func(b []byte) error {
		_, err := near.Write(b)
		wrote <- err
		return err
	}}
	sess.mu.Unlock()

	nextNear, nextFar := net.Pipe()
	defer nextFar.Close()
	next := &romeConn{carrier: romeT, netConn: nextNear}
	start := time.Now()
	if !sess.resume(next) {
		t.Fatal("the session did not move")
	}
	if d := time.Since(start); d > romeGoAwayWait/2 {
		t.Fatalf("resume waited %v for the old connection", d)
	}
	if sess.connection() != next {
		t.Fatal("the session is not on the new connection")
	}
	select {
	case err := <-wrote:
		if err == nil {
			t.Fatal("the blocked write to the old connection succeeded")
		}
	case <-time.After(romeGoAwayWait + 3*time.Second):
		t.Fatal("the old connection was not closed")
	}
}
