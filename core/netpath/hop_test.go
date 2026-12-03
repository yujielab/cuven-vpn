package netpath

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestHopDerivation(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:1:2::/64")
	a0 := HopAddress(prefix, []byte("day secret"), 0)
	a1 := HopAddress(prefix, []byte("day secret"), 1)
	if !prefix.Contains(a0) || !prefix.Contains(a1) || a0 == a1 {
		t.Fatalf("hops %v %v", a0, a1)
	}
	if HopAddress(prefix, []byte("day secret"), 0) != a0 {
		t.Fatal("not deterministic")
	}
	if HopAddress(prefix, []byte("next day"), 0) == a0 {
		t.Fatal("secret does not change the hop")
	}
	for _, bad := range []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/96")} {
		if HopAddress(bad, []byte("s"), 0).IsValid() {
			t.Fatalf("hop in %v", bad)
		}
	}
	if HopAddress(prefix, nil, 0).IsValid() || HopPort(10, 20, nil, 0) != 0 || HopPort(20, 10, []byte("s"), 0) != 0 {
		t.Fatal("empty secret or range")
	}
	seen := map[uint16]bool{}
	for i := range uint32(200) {
		p := HopPort(40000, 40009, []byte("s"), i)
		if p < 40000 || p > 40009 {
			t.Fatalf("port %d", p)
		}
		seen[p] = true
	}
	if len(seen) != 10 {
		t.Fatalf("ports cover %d of 10", len(seen))
	}
}

// destRecorder records the destinations a socket writes to.
type destRecorder struct {
	rawSocket
	mu    sync.Mutex
	dests map[netip.AddrPort]int
}

func (d *destRecorder) note(addr net.Addr) {
	if ap, ok := addrPortOf(addr); ok {
		d.mu.Lock()
		d.dests[ap]++
		d.mu.Unlock()
	}
}

func (d *destRecorder) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	d.note(addr)
	return d.rawSocket.WriteMsgUDP(b, oob, addr)
}

func (d *destRecorder) WriteTo(b []byte, addr net.Addr) (int, error) {
	d.note(addr)
	return d.rawSocket.WriteTo(b, addr)
}

// TestQUICConnHop: a hop sends to another address of the same relay (127.0.0.2 reaches a server bound to
// 0.0.0.0), the connection lives on, and a hop back to the dialed address works too.
func TestQUICConnHop(t *testing.T) {
	server := startQUICServerAt(t, "0.0.0.0:0")
	port := server.addr.Port()
	var mu sync.Mutex
	var recorders []*destRecorder
	hook := func(c *pathConn) {
		r := &destRecorder{rawSocket: c.raw, dests: map[netip.AddrPort]int{}}
		c.raw = r
		mu.Lock()
		recorders = append(recorders, r)
		mu.Unlock()
	}
	pathHook.Store(&hook)
	defer pathHook.Store(nil)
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
	hop := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port)
	if err := conn.Hop(ctx, Hint{}, hop); err != nil {
		t.Fatal(err)
	}
	if conn.Target() != hop {
		t.Fatalf("target %v", conn.Target())
	}
	second := askUntilMoved(t, stream, first)
	if second == first {
		t.Fatal("server still sees the first path")
	}
	mu.Lock()
	hopSocket := recorders[len(recorders)-1]
	mu.Unlock()
	hopSocket.mu.Lock()
	toHop, toRemote := hopSocket.dests[hop], hopSocket.dests[remote]
	hopSocket.mu.Unlock()
	if toHop == 0 || toRemote != 0 {
		t.Fatalf("hop socket wrote %d packets to the hop and %d to the dialed address", toHop, toRemote)
	}
	if err := conn.Hop(ctx, Hint{}, remote); err != nil {
		t.Fatal(err)
	}
	if conn.Target() != remote {
		t.Fatal("not back on the dialed address")
	}
	askUntilMoved(t, stream, second)
	if conn.Conn.Context().Err() != nil {
		t.Fatal("connection closed")
	}
	if err := conn.Hop(ctx, Hint{}, netip.AddrPort{}); err == nil {
		t.Fatal("hop to nowhere")
	}
}

// TestRetiredSocketsAreReleased: after releaseLinger a retired path's OS socket is closed, the connection lives, and
// a connection can move more often than MaxPaths.
func TestRetiredSocketsAreReleased(t *testing.T) {
	defer func(d time.Duration) { releaseLinger = d }(releaseLinger)
	releaseLinger = 50 * time.Millisecond
	server := startQUICServerAt(t, "0.0.0.0:0")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	remote := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server.addr.Port())
	conn, err := DialQUIC(ctx, remote, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	last := ask(t, stream)
	for i := range 3 * MaxPaths {
		target := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, byte(2 + i%5)}), remote.Port())
		if err := conn.Hop(ctx, Hint{}, target); err != nil {
			t.Fatalf("hop %d: %v", i, err)
		}
		last = askUntilMoved(t, stream, last)
		time.Sleep(2 * releaseLinger)
	}
	if open := conn.paths(); open > 2 {
		t.Fatalf("%d sockets still open", open)
	}
	conn.mu.Lock()
	sockets := append([]*pathConn(nil), conn.sockets...)
	conn.mu.Unlock()
	if len(sockets) != 3*MaxPaths+1 {
		t.Fatalf("%d paths retained", len(sockets))
	}
	_ = conn.Close(0, "")
	for i, s := range sockets {
		if !s.isClosed() {
			t.Fatalf("path %d not closed", i)
		}
	}
}

func TestHopSecret(t *testing.T) {
	day := time.Date(2026, 12, 2, 23, 59, 0, 0, time.UTC)
	a := HopSecret([]byte("relay key"), day)
	if len(a) != 32 || string(HopSecret([]byte("relay key"), day.Add(-time.Hour))) != string(a) {
		t.Fatal("not stable within a day")
	}
	if string(HopSecret([]byte("relay key"), day.Add(2*time.Minute))) == string(a) {
		t.Fatal("same secret the next day")
	}
	if string(HopSecret([]byte("other key"), day)) == string(a) || HopSecret(nil, day) != nil {
		t.Fatal("key does not matter")
	}
}

func TestHopRefusesAnotherFamily(t *testing.T) {
	c := &QUICConn{remote: netip.MustParseAddrPort("127.0.0.1:443")}
	if err := c.Hop(t.Context(), Hint{}, netip.MustParseAddrPort("[2001:db8::1]:443")); err == nil {
		t.Fatal("hop to another family")
	}
}

// TestMigrateWithoutHopKeepsSockets: with hopping off (no Hop ever), Migrate behaves as in stage 11: retired
// sockets stay open until Close and every socket counts towards MaxPaths, whatever releaseLinger is.
func TestMigrateWithoutHopKeepsSockets(t *testing.T) {
	defer func(d time.Duration) { releaseLinger = d }(releaseLinger)
	releaseLinger = time.Millisecond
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
	last := ask(t, stream)
	for conn.paths() < MaxPaths {
		if err := conn.Migrate(ctx, Hint{}); err != nil {
			t.Fatal(err)
		}
		last = askUntilMoved(t, stream, last)
		time.Sleep(10 * releaseLinger)
	}
	conn.mu.Lock()
	sockets := append([]*pathConn(nil), conn.sockets...)
	conn.mu.Unlock()
	for i, s := range sockets {
		if s.released.Load() || s.isClosed() {
			t.Fatalf("socket %d released without a hop", i)
		}
	}
	if err := conn.Migrate(ctx, Hint{}); err == nil {
		t.Fatal("migrated beyond MaxPaths without a hop")
	}
}
