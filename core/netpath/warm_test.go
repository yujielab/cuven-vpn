package netpath

import (
	"context"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// A prepared standby path is validated while the connection stays where it is, and a later Migrate onto the same
// interface switches to it without a probe; the server follows on the first packet there.
func TestPrepareThenMigrateSwitchesWithoutProbe(t *testing.T) {
	server := startQUICServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := DialQUIC(ctx, server.addr, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)
	standby := Hint{Available: true, Name: "standby0"}
	if _, ok := conn.Prepared(standby); ok {
		t.Fatal("a standby path before Prepare")
	}
	if err := conn.Prepare(ctx, standby); err != nil {
		t.Fatal(err)
	}
	if age, ok := conn.Prepared(standby); !ok || age > 5*time.Second {
		t.Fatalf("Prepared = %v, %v after Prepare", age, ok)
	}
	if _, ok := conn.Prepared(Hint{Available: true, Name: "other0"}); ok {
		t.Fatal("the standby path answers for another interface")
	}
	// The connection has not moved.
	if got := ask(t, stream); got != first {
		t.Fatalf("server saw %s, then %s after Prepare alone", first, got)
	}
	// A second Prepare validates the same path again: no further socket.
	sockets := conn.paths()
	if err := conn.Prepare(ctx, standby); err != nil {
		t.Fatal(err)
	}
	if got := conn.paths(); got != sockets {
		t.Fatalf("%d open sockets after a second Prepare, %d before", got, sockets)
	}

	// Sockets opened from here on answer nothing: a Migrate that probed would fail.
	dropNext := func(c *pathConn) { c.raw = &faultyRaw{rawSocket: c.raw}; c.raw.(*faultyRaw).drop.Store(true) }
	pathHook.Store(&dropNext)
	defer pathHook.Store(nil)
	before := WarmSwitches()
	start := time.Now()
	if err := conn.Migrate(ctx, standby); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("the prepared switch took %v", elapsed)
	}
	if WarmSwitches() != before+1 {
		t.Fatal("the migration did not use the prepared path")
	}
	if second := askUntilMoved(t, stream, first); second == first {
		t.Fatalf("server still sees %s after the switch", first)
	}
	if _, ok := conn.Prepared(standby); ok {
		t.Fatal("the standby path remains after the switch")
	}
}

// A standby path for one interface is dropped when another is prepared, and DropStandby abandons it; the
// connection stays up and a plain Migrate still works.
func TestPrepareReplacesAndDrops(t *testing.T) {
	server := startQUICServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := DialQUIC(ctx, server.addr, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)
	a, b := Hint{Available: true, Name: "a0"}, Hint{Available: true, Name: "b0"}
	if err := conn.Prepare(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := conn.Prepare(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.Prepared(a); ok {
		t.Fatal("the first standby path remains after another was prepared")
	}
	conn.DropStandby()
	if _, ok := conn.Prepared(b); ok {
		t.Fatal("the standby path remains after DropStandby")
	}
	before := WarmSwitches()
	if err := conn.Migrate(ctx, b); err != nil {
		t.Fatal(err)
	}
	if WarmSwitches() != before {
		t.Fatal("a dropped standby path was switched to")
	}
	if second := askUntilMoved(t, stream, first); second == first {
		t.Fatalf("server still sees %s after the migration", first)
	}
}

// A standby path older than StandbyFresh is not switched to blindly: Migrate probes as before.
func TestStaleStandbyIsProbedAgain(t *testing.T) {
	server := startQUICServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := DialQUIC(ctx, server.addr, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	standby := Hint{Available: true, Name: "standby0"}
	if err := conn.Prepare(ctx, standby); err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	conn.standby.validatedAt = time.Now().Add(-StandbyFresh - time.Second)
	conn.mu.Unlock()
	before := WarmSwitches()
	if err := conn.Migrate(ctx, standby); err != nil {
		t.Fatal(err)
	}
	if WarmSwitches() != before {
		t.Fatal("a stale standby path was switched to without a probe")
	}
}
