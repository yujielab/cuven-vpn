package netpath

import (
	"context"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// eagerClient dials server, makes one round trip and then loses its path: the next write fails as on an interface
// that went away, which marks the active socket gone.
func eagerClient(t *testing.T, ctx context.Context, server *quicServer) (*QUICConn, *quic.Stream, string, func() []*faultyRaw) {
	t.Helper()
	faults := hookPaths(t)
	conn, err := DialQUIC(ctx, server.addr, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(0, "") })
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)
	faults()[0].fail(syscallError(syscall.ENETDOWN), nil)
	if _, err := stream.Write([]byte{1}); err != nil { // lost with the path; QUIC sends it again after the move
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !conn.active.gone.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the failed write did not mark the path gone")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return conn, stream, first, faults
}

// readLine reads the server's answer to a byte already written.
func readLine(t *testing.T, stream *quic.Stream) string {
	t.Helper()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	var line []byte
	buf := make([]byte, 1)
	for {
		if _, err := stream.Read(buf); err != nil {
			t.Fatal(err)
		}
		if buf[0] == '\n' {
			return string(line)
		}
		line = append(line, buf[0])
	}
}

// With the old path gone, an eager Migrate returns without waiting for the probe, and a server that migrates
// before validation follows on the first packet: it counts the move as made before validation.
func TestEagerMigration(t *testing.T) {
	SetEagerMigration(true)
	defer SetEagerMigration(false)
	server := startQUICServerWith(t, "127.0.0.1:0", &quic.Config{MaxIdleTimeout: 10 * time.Second, MigrateBeforeValidation: true})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, stream, first, _ := eagerClient(t, ctx, server)
	moved, _ := EagerSwitches()
	followed := quic.EagerMigrations()
	start := time.Now()
	if err := conn.Migrate(ctx, Hint{}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 100*time.Millisecond {
		t.Fatalf("the eager Migrate took %v", took)
	}
	if now, _ := EagerSwitches(); now != moved+1 {
		t.Fatal("the migration was not eager")
	}
	// The byte written into the dead path arrives over the new one. Its answer may still name the old address: the
	// server's stream reader can run before the packet that carried the byte has moved the connection.
	readLine(t, stream)
	if got := askUntilMoved(t, stream, first); got == first {
		t.Fatalf("server still sees %s after the migration", first)
	}
	if quic.EagerMigrations() != followed+1 {
		t.Fatalf("the server followed %d times before validation, want 1", quic.EagerMigrations()-followed)
	}
	// The path is validated in the background: nothing is left unproven, and the connection carries on.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, unproven := EagerSwitches(); unproven != 0 && time.Now().After(deadline) {
			t.Fatal("the new path was never validated")
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
		if conn.Conn.Context().Err() != nil {
			t.Fatal("connection closed")
		}
	}
	for range 5 {
		if got := ask(t, stream); got == first {
			t.Fatalf("the server went back to %s", first)
		}
	}
}

// A server without the option follows the eager client once it has validated the path, as it does today.
func TestEagerMigrationAgainstUpstreamServer(t *testing.T) {
	SetEagerMigration(true)
	defer SetEagerMigration(false)
	server := startQUICServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, stream, first, _ := eagerClient(t, ctx, server)
	followed := quic.EagerMigrations()
	if err := conn.Migrate(ctx, Hint{}); err != nil {
		t.Fatal(err)
	}
	// The server keeps the old address until it has validated the new one (the loopback's old socket still
	// receives, so the first answer may come from there), then follows.
	readLine(t, stream)
	if got := askUntilMoved(t, stream, first); got == first {
		t.Fatalf("server still sees %s after the migration", first)
	}
	if quic.EagerMigrations() != followed {
		t.Fatal("a server without the option followed before validation")
	}
}

// While the old path works (no failed write), Migrate validates first even with the switch on.
func TestEagerMigrationNeedsAGonePath(t *testing.T) {
	SetEagerMigration(true)
	defer SetEagerMigration(false)
	server := startQUICServerWith(t, "127.0.0.1:0", &quic.Config{MaxIdleTimeout: 10 * time.Second, MigrateBeforeValidation: true})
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
	moved, _ := EagerSwitches()
	if err := conn.Migrate(ctx, Hint{}); err != nil {
		t.Fatal(err)
	}
	if now, _ := EagerSwitches(); now != moved {
		t.Fatal("an eager migration off a working path")
	}
	if got := askUntilMoved(t, stream, first); got == first {
		t.Fatalf("server still sees %s after the migration", first)
	}
}

// With the switch off (the default) a gone path changes nothing: Migrate probes first.
func TestEagerMigrationOffByDefault(t *testing.T) {
	server := startQUICServerWith(t, "127.0.0.1:0", &quic.Config{MaxIdleTimeout: 10 * time.Second, MigrateBeforeValidation: true})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, stream, first, _ := eagerClient(t, ctx, server)
	moved, _ := EagerSwitches()
	if err := conn.Migrate(ctx, Hint{}); err != nil {
		t.Fatal(err)
	}
	if now, _ := EagerSwitches(); now != moved {
		t.Fatal("an eager migration with the switch off")
	}
	readLine(t, stream) // the first answer may still name the old address: the server follows once it validated
	if got := askUntilMoved(t, stream, first); got == first {
		t.Fatalf("server still sees %s after the migration", first)
	}
}
