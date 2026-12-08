package netpath

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// silentUDP is an address that takes packets and answers nothing: a blocked address, as the client sees it.
func silentUDP(t *testing.T, host string) netip.AddrPort {
	t.Helper()
	c, err := net.ListenPacket("udp4", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return netip.MustParseAddrPort(c.LocalAddr().String())
}

// TestHopRaceLeavesSilentTargets: with the path in use and a hop port both silent, the race moves the connection
// to the relay's other address, streams and all; the silent racers' sockets are released.
func TestHopRaceLeavesSilentTargets(t *testing.T) {
	defer func(d time.Duration) { releaseLinger = d }(releaseLinger)
	releaseLinger = 10 * time.Millisecond
	server := startQUICServerAt(t, "0.0.0.0:0")
	port := server.addr.Port()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	remote := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	conn, err := DialQUIC(ctx, remote, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)
	other := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port)
	targets := []netip.AddrPort{silentUDP(t, "127.0.0.1"), silentUDP(t, "127.0.0.1"), other}
	started := time.Now()
	won, err := conn.HopRace(ctx, Hint{}, targets, 2*time.Second, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if won != other || conn.Target() != other {
		t.Fatalf("won %v, target %v, want %v", won, conn.Target(), other)
	}
	if took := time.Since(started); took > time.Second {
		t.Fatalf("the race waited %v for the silent targets", took)
	}
	if askUntilMoved(t, stream, first) == first {
		t.Fatal("the server still sees the first path")
	}
	deadline := time.Now().Add(2 * time.Second)
	for conn.paths() > 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := conn.paths(); n != 1 {
		t.Fatalf("%d sockets open after the race, want 1", n)
	}
}

// TestHopRacePrefersTheFirstTarget: when the path in use answers too (a new socket cures the stall), the
// connection stays on its address and port though another address validated as well.
func TestHopRacePrefersTheFirstTarget(t *testing.T) {
	server := startQUICServerAt(t, "0.0.0.0:0")
	port := server.addr.Port()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	remote := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	conn, err := DialQUIC(ctx, remote, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)
	other := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port)
	// One race: the relay follows at most three unvalidated paths at a time and forgets one after 5 s without a
	// packet (quic-go's path manager), so a second race right behind the first could be ignored.
	won, err := conn.HopRace(ctx, Hint{}, []netip.AddrPort{remote, other}, 2*time.Second, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if won != remote || conn.Target() != remote {
		t.Fatalf("won %v, want the dialed address %v", won, remote)
	}
	if askUntilMoved(t, stream, first) == first {
		t.Fatal("the server still sees the first socket")
	}
}

// TestHopRaceAllSilent: when nothing validates, the connection stays where it was and still works.
func TestHopRaceAllSilent(t *testing.T) {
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
	if _, err := conn.HopRace(ctx, Hint{}, []netip.AddrPort{silentUDP(t, "127.0.0.1"), silentUDP(t, "127.0.0.1")},
		300*time.Millisecond, 20*time.Millisecond); err == nil {
		t.Fatal("a race among silent targets succeeded")
	}
	if conn.Target() != server.addr {
		t.Fatalf("target moved to %v", conn.Target())
	}
	if ask(t, stream) != first {
		t.Fatal("the connection left its path")
	}
	// Another family, or no target at all, is refused without touching the connection.
	if _, err := conn.HopRace(ctx, Hint{}, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:443")}, time.Second, 0); err == nil {
		t.Fatal("a race to another family succeeded")
	}
}

// TestHopRaceAbandon: a race that validated a path and is abandoned (the old path answered after all) moves
// nothing, and the connection keeps working where it was.
func TestHopRaceAbandon(t *testing.T) {
	server := startQUICServerAt(t, "0.0.0.0:0")
	port := server.addr.Port()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	remote := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	conn, err := DialQUIC(ctx, remote, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)
	other := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port)
	race, err := conn.StartHopRace(ctx, Hint{}, []netip.AddrPort{remote, other}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-race.Validated():
	case <-ctx.Done():
		t.Fatal("no path validated")
	}
	race.Abandon()
	if conn.Target() != remote {
		t.Fatalf("an abandoned race moved the connection to %v", conn.Target())
	}
	if ask(t, stream) != first {
		t.Fatal("the server sees another path after an abandoned race")
	}
}
