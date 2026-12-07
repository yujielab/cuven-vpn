package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/rometest"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The protocol switch end to end: a device stack (tunnel.Client) on the engine's WriteBatch/ReadBatch, Rome on the
// real relay (rometest) and Solomon on a stand-in backend with the same packet interface (core/tunnel's netstack,
// dialing directly), behind StartWireGuard's openWireGuard seam.

// solomonStandIn counts the TCP connections the Solomon backend carried and whether it was closed.
type solomonStandIn struct {
	opened    atomic.Int32
	closed    atomic.Int32
	udpOpened atomic.Int32
}

// directUDP is a stand-in UDP session: a host socket.
type directUDP struct{ c *net.UDPConn }

func (u directUDP) Send(b []byte, target string) error {
	a, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return err
	}
	_, err = u.c.WriteToUDP(b, a)
	return err
}

func (u directUDP) Receive(ctx context.Context) ([]byte, string, error) {
	stop := context.AfterFunc(ctx, func() { _ = u.c.SetReadDeadline(time.Now()) })
	defer stop()
	b := make([]byte, 2048)
	n, from, err := u.c.ReadFromUDP(b)
	if err != nil {
		return nil, "", err
	}
	return b[:n], from.String(), nil
}

func (u directUDP) Close() error { return u.c.Close() }

type standInTunnel struct {
	*tunnel.Tunnel
	s *solomonStandIn
}

func (t standInTunnel) Close() error {
	t.s.closed.Add(1)
	return t.Tunnel.Close()
}

func (s *solomonStandIn) install(t *testing.T) {
	saved := openWireGuard
	openWireGuard = func(ctx context.Context, _ wg.Config, mtu int) (packetTunnel, error) {
		var d net.Dialer
		stack, err := tunnel.OpenRelay(ctx, tunnel.Relay{
			OpenTCP: func(ctx context.Context, addr string) (net.Conn, error) {
				s.opened.Add(1)
				return d.DialContext(ctx, "tcp", addr)
			},
			OpenUDP: func() (tunnel.UDPSession, error) {
				s.udpOpened.Add(1)
				c, err := net.ListenUDP("udp4", nil)
				if err != nil {
					return nil, err
				}
				return directUDP{c}, nil
			},
		}, tunnel.Options{MTU: uint32(mtu)})
		if err != nil {
			return nil, err
		}
		return standInTunnel{stack, s}, nil
	}
	t.Cleanup(func() { openWireGuard = saved })
}

// device is the phone's own TCP/IP stack on the engine.
type device struct {
	client *tunnel.Client
	stop   context.CancelFunc
	done   chan struct{}
}

var switchDeviceAddr = netip.MustParseAddr("10.77.0.2")

func newDevice(t *testing.T, e *Engine) *device {
	t.Helper()
	c, err := tunnel.NewClient(tunnel.ClientOptions{Local4: switchDeviceAddr, Output: func(packets [][]byte) error {
		var batch []byte
		for _, p := range packets {
			batch = binary.BigEndian.AppendUint16(batch, uint16(len(p)))
			batch = append(batch, p...)
		}
		_ = e.WriteBatch(batch)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &device{client: c, stop: cancel, done: make(chan struct{})}
	go func() {
		defer close(d.done)
		for ctx.Err() == nil {
			batch, err := e.ReadBatch()
			if err != nil {
				return
			}
			for len(batch) >= 2 {
				n := int(binary.BigEndian.Uint16(batch))
				c.Deliver(append([]byte(nil), batch[2:2+n]...))
				batch = batch[2+n:]
			}
		}
	}()
	t.Cleanup(func() { cancel(); _ = c.Close() })
	return d
}

// echoServer echoes TCP on the host's non-loopback address (loopback is always blocked in the tunnel).
func echoServer(t *testing.T) netip.AddrPort {
	t.Helper()
	host := hostAddr(t)
	ln, err := net.Listen("tcp4", net.JoinHostPort(host.String(), "0"))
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
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

func hostAddr(t *testing.T) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() &&
			!tunnel.IsAlwaysBlocked(p.Addr()) {
			return p.Addr()
		}
	}
	t.Skip("no non-loopback IPv4 address to serve the echo on")
	return netip.Addr{}
}

// echoRound writes n bytes on c and reads them back.
func echoRound(t *testing.T, c net.Conn, n int, fill byte) {
	t.Helper()
	b := bytes.Repeat([]byte{fill}, n)
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	errc := make(chan error, 1)
	go func() { _, err := c.Write(b); errc <- err }()
	got := make([]byte, n)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("echo of %d bytes: %v", n, err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, b) {
		t.Fatal("echo corrupted")
	}
}

func protocolState(t *testing.T, e *Engine) (active, draining, lastError string) {
	t.Helper()
	var s struct{ Active, Draining, LastError string }
	if err := json.Unmarshal([]byte(e.ProtocolState()), &s); err != nil {
		t.Fatal(err)
	}
	return s.Active, s.Draining, s.LastError
}

func waitDrained(t *testing.T, e *Engine) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, draining, _ := protocolState(t, e); draining == "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the old protocol never finished draining")
}

func fastDrain(t *testing.T) {
	saved := [4]time.Duration{drainTCPIdle, drainUDPIdle, drainTick, protocolSwitchTimeout}
	drainTCPIdle, drainUDPIdle, drainTick = 3*time.Second, time.Second, 100*time.Millisecond
	t.Cleanup(func() {
		drainTCPIdle, drainUDPIdle, drainTick, protocolSwitchTimeout = saved[0], saved[1], saved[2], saved[3]
	})
}

// heapPeak samples the process's in-use heap until stopped.
func heapPeak() (stop func() uint64) {
	var peak atomic.Uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	return func() uint64 { close(done); wg.Wait(); return peak.Load() }
}

// TestSwitchProtocolBothWays: Solomon → Rome → Solomon under traffic. A TCP connection open across the switch keeps
// its backend and finishes intact; a new one uses the new protocol at once; the old backend closes after its flows
// end.
func TestSwitchProtocolBothWays(t *testing.T) {
	fastDrain(t)
	relay := rometest.Start(t, rometest.Options{})
	link := relay.NewUser(t, "")
	sol := &solomonStandIn{}
	sol.install(t)
	echo := echoServer(t)
	liveHeap := func() float64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc) / (1 << 20)
	}
	baseline := liveHeap() // the relay, the echo server and the test, before the engine

	e := NewEngine()
	if err := e.StartWireGuard("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.SetRomeLink(mustEncode(t, link), false); err != nil {
		t.Fatal(err)
	}
	dev := newDevice(t, e)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	long, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, long, 64<<10, 'a')
	if n := sol.opened.Load(); n != 1 {
		t.Fatalf("Solomon carried %d connections, want 1", n)
	}

	// A steady stream on the long connection while the protocol switches under it.
	streaming := make(chan struct{})
	streamed := make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-streaming:
				streamed <- nil
				return
			default:
			}
			b := bytes.Repeat([]byte{byte('A' + i%26)}, 4096)
			_ = long.SetDeadline(time.Now().Add(15 * time.Second))
			if _, err := long.Write(b); err != nil {
				streamed <- err
				return
			}
			got := make([]byte, len(b))
			if _, err := io.ReadFull(long, got); err != nil || !bytes.Equal(got, b) {
				streamed <- errors.Join(errors.New("stream corrupted across the switch"), err)
				return
			}
		}
	}()

	stopHeap := heapPeak()
	if err := e.SwitchProtocol(ProtocolRome); err != nil {
		t.Fatal(err)
	}
	if active, draining, _ := protocolState(t, e); active != ProtocolRome || draining != ProtocolSolomon {
		t.Fatalf("after the switch: active %q, draining %q", active, draining)
	}
	fresh, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, fresh, 256<<10, 'r')
	peak := stopHeap()
	bothUp := liveHeap() // both backends up, the old one still carrying a connection
	if n := sol.opened.Load(); n != 1 {
		t.Fatalf("a connection opened after the switch went to Solomon (%d connections)", n)
	}
	if sol.closed.Load() != 0 {
		t.Fatal("Solomon closed while a connection was still on it")
	}
	close(streaming)
	if err := <-streamed; err != nil {
		t.Fatal(err)
	}
	echoRound(t, long, 64<<10, 'z') // still intact on Solomon
	_ = long.Close()
	_ = fresh.Close()
	waitDrained(t, e)
	if sol.closed.Load() != 1 {
		t.Fatal("Solomon was not closed after its connections ended")
	}
	t.Logf("heap: live %.1f MiB before the engine, %.1f MiB with both backends up (+%.1f MiB); in-use peak during the "+
		"switch %.1f MiB (whole test process: relay, echo and device stack included)", baseline, bothUp, bothUp-baseline,
		float64(peak)/(1<<20))

	// And back to Solomon, with a Rome connection open across the switch.
	onRome, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, onRome, 16<<10, 'q')
	if err := e.SwitchProtocol(ProtocolSolomon); err != nil {
		t.Fatal(err)
	}
	back, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, back, 16<<10, 's')
	if n := sol.opened.Load(); n != 2 {
		t.Fatalf("Solomon carried %d connections after switching back, want 2", n)
	}
	echoRound(t, onRome, 16<<10, 'w') // still intact on Rome
	_ = onRome.Close()
	_ = back.Close()
	waitDrained(t, e)
	if active, _, lastError := protocolState(t, e); active != ProtocolSolomon || lastError != "" {
		t.Fatalf("active %q, lastError %q", active, lastError)
	}

	e.Stop()
	dev.stop()
	_ = dev.client.Close()
	assertNoEngineGoroutines(t)
}

// assertNoEngineGoroutines fails if a goroutine of the engine, a backend or the netstack outlives Stop (the test's
// relay and echo server are not counted).
func assertNoEngineGoroutines(t *testing.T) {
	t.Helper()
	var leaked []string
	deadline := time.Now().Add(5 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		leaked = leaked[:0]
		for _, g := range strings.Split(string(buf), "\n\n") {
			if strings.Contains(g, "/core/romeclient.") || strings.Contains(g, "/core/tunnel.") ||
				strings.Contains(g, "/core/mobile.") && !strings.Contains(g, "_test.go") {
				leaked = append(leaked, g)
			}
		}
		if len(leaked) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(leaked) > 0 {
		t.Errorf("%d goroutines of the engine or a backend outlived Stop:\n%s", len(leaked), strings.Join(leaked, "\n\n"))
	}
}

// TestSwitchProtocolFailureStays: a protocol that does not come up in time leaves the engine on the current one,
// working, with the reason in lastError.
func TestSwitchProtocolFailureStays(t *testing.T) {
	fastDrain(t)
	protocolSwitchTimeout = time.Second
	sol := &solomonStandIn{}
	sol.install(t)
	echo := echoServer(t)
	// A Rome link to a UDP socket that never answers and a TCP port that is closed.
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	ap := silent.LocalAddr().(*net.UDPAddr).AddrPort()
	dead := mustEncode(t, rome.Link{Name: "dead", Hosts: []netip.Addr{ap.Addr()}, Port: ap.Port(), SNI: "relay.test",
		Carriers: rome.CarrierQUIC | rome.CarrierTCP})

	e := NewEngine()
	defer e.Stop()
	if err := e.StartWireGuard("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.SetRomeLink(dead, false); err != nil {
		t.Fatal(err)
	}
	dev := newDevice(t, e)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	c, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, c, 8<<10, 'x')
	if err := e.SwitchProtocol(ProtocolRome); err == nil {
		t.Fatal("a switch to a dead Rome link succeeded")
	}
	active, draining, lastError := protocolState(t, e)
	if active != ProtocolSolomon || draining != "" || lastError == "" {
		t.Fatalf("after a failed switch: active %q, draining %q, lastError %q", active, draining, lastError)
	}
	echoRound(t, c, 8<<10, 'y')
	again, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, again, 8<<10, 'v')
	if sol.closed.Load() != 0 {
		t.Fatal("the running protocol was closed by a failed switch")
	}
	if err := e.SwitchProtocol("nope"); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown protocol: %v", err)
	}
}

func mustEncode(t *testing.T, l rome.Link) string {
	t.Helper()
	s, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// udpEchoServer echoes UDP on the host's non-loopback address, as a DNS server answers queries.
func udpEchoServer(t *testing.T) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(hostAddr(t), 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(b[:n], from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func udpRound(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	for range 20 { // UDP: retry a lost datagram, as a resolver does
		_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 64)
		n, err := c.Read(b)
		if err == nil && string(b[:n]) == msg {
			return
		}
	}
	t.Fatalf("no UDP answer to %q", msg)
}

// TestSwitchProtocolUDP: DNS keeps working through a switch. A UDP flow in progress stays on its backend, a new
// query (a new flow) goes to the new protocol.
func TestSwitchProtocolUDP(t *testing.T) {
	fastDrain(t)
	relay := rometest.Start(t, rometest.Options{})
	link := relay.NewUser(t, "")
	sol := &solomonStandIn{}
	sol.install(t)
	dns := udpEchoServer(t)

	e := NewEngine()
	defer e.Stop()
	if err := e.StartWireGuard("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.SetRomeLink(mustEncode(t, link), false); err != nil {
		t.Fatal(err)
	}
	dev := newDevice(t, e)
	before, err := dev.client.DialUDP(dns)
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	udpRound(t, before, "q1")
	if n := sol.udpOpened.Load(); n != 1 {
		t.Fatalf("Solomon carried %d UDP flows, want 1", n)
	}
	if err := e.SwitchProtocol(ProtocolRome); err != nil {
		t.Fatal(err)
	}
	udpRound(t, before, "q2") // the flow in progress, still on Solomon
	after, err := dev.client.DialUDP(dns)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	udpRound(t, after, "q3")
	if n := sol.udpOpened.Load(); n != 1 {
		t.Fatalf("a UDP flow opened after the switch went to Solomon (%d flows)", n)
	}
	if relay.Server.Sessions() != 1 {
		t.Fatalf("%d Rome sessions, want 1", relay.Server.Sessions())
	}
	waitDrained(t, e) // the old flow idles out (drainUDPIdle)
	udpRound(t, after, "q4")
}

// TestStartRomeThenSolomon: StartRome runs on romeclient over the netstack, and SetSolomonParams lets it switch to
// Solomon; the Rome backend closes once its connection ended.
func TestStartRomeThenSolomon(t *testing.T) {
	fastDrain(t)
	relay := rometest.Start(t, rometest.Options{})
	link := relay.NewUser(t, "")
	sol := &solomonStandIn{}
	sol.install(t)
	echo := echoServer(t)

	e := NewEngine()
	defer e.Stop()
	if err := e.StartRome(mustEncode(t, link), 1280, false, false); err != nil {
		t.Fatal(err)
	}
	if active, _, _ := protocolState(t, e); active != ProtocolRome {
		t.Fatalf("active %q after StartRome", active)
	}
	if err := e.SetSolomonParams("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	dev := newDevice(t, e)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	onRome, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, onRome, 128<<10, 'r')
	if err := e.SwitchProtocol(ProtocolSolomon); err != nil {
		t.Fatal(err)
	}
	onSolomon, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, onSolomon, 128<<10, 's')
	echoRound(t, onRome, 16<<10, 'x')
	if n := sol.opened.Load(); n != 1 {
		t.Fatalf("Solomon carried %d connections, want 1", n)
	}
	_ = onRome.Close()
	waitDrained(t, e)
	deadline := time.Now().Add(3 * time.Second)
	for relay.Server.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := relay.Server.Sessions(); n != 0 {
		t.Fatalf("%d Rome sessions left on the relay after the drain", n)
	}
	echoRound(t, onSolomon, 16<<10, 'y')
}
