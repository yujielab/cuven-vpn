package romeclient

import (
	"context"
	"net/http"
	"testing"
	"time"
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
