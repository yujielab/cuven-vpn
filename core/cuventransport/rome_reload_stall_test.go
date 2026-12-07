package cuventransport

import (
	"os"
	"testing"
	"time"
)

// Review item 3: removing a user whose client does not read its session stream neither hangs the reload (SIGHUP's,
// which also applies Solomon's key changes) nor keeps the session: it ends within romeGoAwayWait.
func TestRomeReloadWithStalledControl(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	c := f.dialQ(t)
	openSessionQ(t, c, u)
	if f.server.Sessions() != 1 {
		t.Fatalf("%d sessions, want 1", f.server.Sessions())
	}
	// The client stops reading: the session stream's writes block (as with a full flow-control window).
	release := make(chan struct{})
	defer close(release)
	f.server.mu.Lock()
	for _, sess := range f.server.sessions {
		control := sess.controlStream()
		control.mu.Lock()
		control.write = func([]byte) error { <-release; return nil }
		control.mu.Unlock()
	}
	f.server.mu.Unlock()

	if err := os.WriteFile(f.server.opts.UsersFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded := make(chan error, 1)
	go func() { _, err := f.server.ReloadUsers(); reloaded <- err }()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("the reload hung on the removed user's stalled session stream")
	}
	deadline := time.Now().Add(romeGoAwayWait + 2*time.Second)
	for f.server.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := f.server.Sessions(); n != 0 {
		t.Fatalf("%d sessions of the removed user remain", n)
	}
}
