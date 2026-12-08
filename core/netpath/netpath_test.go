package netpath

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

// faultyRaw wraps a socket and injects errors.
type faultyRaw struct {
	rawSocket
	writeErr atomic.Pointer[error]
	readErr  atomic.Pointer[error]
	drop     atomic.Bool
}

func (f *faultyRaw) fail(write, read error) {
	if write != nil {
		f.writeErr.Store(&write)
	} else {
		f.writeErr.Store(nil)
	}
	if read != nil {
		f.readErr.Store(&read)
	} else {
		f.readErr.Store(nil)
	}
}

func (f *faultyRaw) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if err := f.writeErr.Load(); err != nil {
		return 0, 0, *err
	}
	if f.drop.Load() {
		return len(b), len(oob), nil
	}
	return f.rawSocket.WriteMsgUDP(b, oob, addr)
}

func (f *faultyRaw) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := f.writeErr.Load(); err != nil {
		return 0, *err
	}
	if f.drop.Load() {
		return len(b), nil
	}
	return f.rawSocket.WriteTo(b, addr)
}

func (f *faultyRaw) Write(b []byte) (int, error) {
	if err := f.writeErr.Load(); err != nil {
		return 0, *err
	}
	return f.rawSocket.Write(b)
}

func (f *faultyRaw) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if err := f.readErr.Load(); err != nil {
		time.Sleep(time.Millisecond)
		return 0, *err
	}
	return f.rawSocket.ReadBatch(ms, flags)
}

func (f *faultyRaw) ReadFrom(b []byte) (int, net.Addr, error) {
	if err := f.readErr.Load(); err != nil {
		time.Sleep(time.Millisecond)
		return 0, nil, *err
	}
	return f.rawSocket.ReadFrom(b)
}

func syscallError(errno syscall.Errno) error {
	return &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", errno)}
}

// hookPaths wraps every new socket in a faultyRaw and returns them in order.
func hookPaths(t *testing.T) func() []*faultyRaw {
	t.Helper()
	var mu sync.Mutex
	var faults []*faultyRaw
	hook := func(c *pathConn) {
		f := &faultyRaw{rawSocket: c.raw}
		c.raw = f
		mu.Lock()
		faults = append(faults, f)
		mu.Unlock()
	}
	pathHook.Store(&hook)
	t.Cleanup(func() { pathHook.Store(nil) })
	return func() []*faultyRaw {
		mu.Lock()
		defer mu.Unlock()
		return append([]*faultyRaw(nil), faults...)
	}
}

func TestPathConnHidesVanishedPath(t *testing.T) {
	remote := netip.MustParseAddrPort("127.0.0.1:9")
	faults := hookPaths(t)
	conn, err := listenPath(remote, Hint{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fault := faults()[0]
	var kicks atomic.Int32
	conn.setWriteErrorHandler(func() { kicks.Add(1) })
	for _, errno := range []syscall.Errno{syscall.ENETDOWN, syscall.EADDRNOTAVAIL, syscall.ENETUNREACH, syscall.ENOBUFS} {
		fault.fail(syscallError(errno), nil)
		if n, err := conn.WriteTo([]byte("abc"), net.UDPAddrFromAddrPort(remote)); n != 3 || err != nil {
			t.Fatalf("%v: WriteTo = %d, %v", errno, n, err)
		}
		if n, _, err := conn.WriteMsgUDP([]byte("abcd"), nil, net.UDPAddrFromAddrPort(remote)); n != 4 || err != nil {
			t.Fatalf("%v: WriteMsgUDP = %d, %v", errno, n, err)
		}
	}
	if kicks.Load() != 8 {
		t.Fatalf("write error callback ran %d times, want 8", kicks.Load())
	}
	fault.fail(syscallError(syscall.EMSGSIZE), nil)
	if _, err := conn.WriteTo([]byte("abc"), net.UDPAddrFromAddrPort(remote)); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("EMSGSIZE became %v", err)
	}
	// A retired path reports nothing.
	conn.retire()
	fault.fail(syscallError(syscall.ENETDOWN), nil)
	if _, err := conn.WriteTo([]byte("abc"), net.UDPAddrFromAddrPort(remote)); err != nil || kicks.Load() != 8 {
		t.Fatalf("retired write: %v, %d callbacks", err, kicks.Load())
	}
}

func TestPathConnReadErrors(t *testing.T) {
	remote := netip.MustParseAddrPort("127.0.0.1:9")
	faults := hookPaths(t)

	t.Run("live path retries", func(t *testing.T) {
		conn, err := listenPath(remote, Hint{})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fault := faults()[len(faults())-1]
		fault.fail(nil, syscallError(syscall.EHOSTUNREACH))
		done := make(chan error, 1)
		go func() {
			_, _, err := conn.ReadFrom(make([]byte, 64))
			done <- err
		}()
		time.Sleep(250 * time.Millisecond)
		fault.fail(nil, nil)
		sender, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer sender.Close()
		_, _ = sender.Write([]byte("x"))
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("read after transient errors: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("read did not recover")
		}
	})

	t.Run("retired path waits for close", func(t *testing.T) {
		conn, err := listenPath(remote, Hint{})
		if err != nil {
			t.Fatal(err)
		}
		fault := faults()[len(faults())-1]
		conn.retire()
		fault.fail(nil, syscallError(syscall.ENETDOWN))
		done := make(chan error, 1)
		go func() {
			_, err := conn.ReadBatch(make([]ipv4.Message, 1), 0)
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatalf("read on a retired path returned %v", err)
		case <-time.After(200 * time.Millisecond):
		}
		_ = conn.Close()
		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read after close returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("read stayed blocked after close")
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})
}

func TestWatchdogThreshold(t *testing.T) {
	for _, test := range []struct {
		srtt, rttvar, want time.Duration
	}{
		{0, 0, time.Second},
		{10 * time.Millisecond, 5 * time.Millisecond, time.Second},
		{400 * time.Millisecond, 10 * time.Millisecond, 1600 * time.Millisecond},
		{400 * time.Millisecond, 300 * time.Millisecond, 1625 * time.Millisecond},
		{2 * time.Second, 0, 5 * time.Second},
	} {
		if got := stallThreshold(test.srtt, test.rttvar); got != test.want {
			t.Fatalf("threshold(%v, %v) = %v, want %v", test.srtt, test.rttvar, got, test.want)
		}
	}
}

type watchFixture struct {
	received atomic.Uint64
	stalls   atomic.Int32
	w        *Watchdog
}

func newWatchFixture() *watchFixture {
	f := &watchFixture{}
	f.w = NewWatchdog(f.received.Load, func() (time.Duration, time.Duration) { return 0, 0 }, func() { f.stalls.Add(1) })
	return f
}

func (f *watchFixture) timerPending() bool {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	return f.w.timer != nil && f.w.pending()
}

func TestWatchdog(t *testing.T) {
	t.Parallel()
	t.Run("idle runs no timer", func(t *testing.T) {
		f := newWatchFixture()
		time.Sleep(50 * time.Millisecond)
		if f.w.timer != nil || f.w.pending() {
			t.Fatal("idle watchdog armed a timer")
		}
	})
	t.Run("silence stalls", func(t *testing.T) {
		t.Parallel()
		f := newWatchFixture()
		start := time.Now()
		f.w.NoteSend()
		for f.stalls.Load() == 0 && time.Since(start) < 3*time.Second {
			time.Sleep(10 * time.Millisecond)
		}
		elapsed := time.Since(start)
		threshold := f.w.Threshold()
		if f.stalls.Load() != 1 || elapsed < threshold || elapsed > threshold+threshold/4+300*time.Millisecond {
			t.Fatalf("%d stalls after %v, threshold %v", f.stalls.Load(), elapsed, threshold)
		}
		if f.w.pending() {
			t.Fatal("watchdog still pending after the stall")
		}
	})
	t.Run("receive clears", func(t *testing.T) {
		t.Parallel()
		f := newWatchFixture()
		f.w.NoteSend()
		time.Sleep(300 * time.Millisecond)
		f.received.Add(1)
		time.Sleep(1500 * time.Millisecond)
		if f.stalls.Load() != 0 || f.w.pending() {
			t.Fatalf("answered send: %d stalls, pending %v", f.stalls.Load(), f.w.pending())
		}
	})
	t.Run("send after receive stays pending", func(t *testing.T) {
		t.Parallel()
		f := newWatchFixture()
		f.w.NoteSend()
		time.Sleep(100 * time.Millisecond)
		f.received.Add(1)
		f.w.NoteSend()
		start := time.Now()
		for f.stalls.Load() == 0 && time.Since(start) < 3*time.Second {
			time.Sleep(10 * time.Millisecond)
		}
		if f.stalls.Load() != 1 {
			t.Fatal("an unanswered send after a receive did not stall")
		}
	})
	t.Run("kick", func(t *testing.T) {
		f := newWatchFixture()
		f.w.Kick()
		f.w.Kick()
		if f.stalls.Load() != 1 {
			t.Fatalf("two kicks within the threshold gave %d stalls", f.stalls.Load())
		}
	})
	t.Run("pause and resume", func(t *testing.T) {
		t.Parallel()
		f := newWatchFixture()
		f.w.NoteSend()
		f.w.Pause()
		f.w.NoteSend()
		f.w.Kick()
		time.Sleep(1300 * time.Millisecond)
		if f.stalls.Load() != 0 {
			t.Fatal("paused watchdog stalled")
		}
		f.w.Resume()
		if f.w.pending() {
			t.Fatal("Resume kept the pending send")
		}
		f.w.NoteSend()
		time.Sleep(1300 * time.Millisecond)
		if f.stalls.Load() != 1 {
			t.Fatalf("resumed watchdog stalled %d times", f.stalls.Load())
		}
		f.w.Stop()
		f.w.NoteSend()
		if f.timerPending() {
			t.Fatal("stopped watchdog armed")
		}
	})
}

// quicServer is an in-process QUIC server whose streams answer each byte
// read with the client's address as the server sees it.
type quicServer struct {
	addr      netip.AddrPort
	tlsConfig *tls.Config
	listener  *quic.Listener
}

func startQUICServer(t *testing.T) *quicServer { return startQUICServerAt(t, "127.0.0.1:0") }

func startQUICServerAt(t *testing.T, listen string) *quicServer {
	return startQUICServerWith(t, listen, &quic.Config{MaxIdleTimeout: 10 * time.Second})
}

// startQUICServerWith is startQUICServerAt with the listener's quic.Config.
func startQUICServerWith(t *testing.T, listen string, conf *quic.Config) *quicServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"netpath.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr(listen, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"netpath-test"},
	}, conf)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						buf := make([]byte, 1)
						for {
							if _, err := stream.Read(buf); err != nil {
								return
							}
							if _, err := io.WriteString(stream, conn.RemoteAddr().String()+"\n"); err != nil {
								return
							}
						}
					}()
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	pool := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(der)
	pool.AddCert(cert)
	return &quicServer{
		addr:      listener.Addr().(*net.UDPAddr).AddrPort(),
		tlsConfig: &tls.Config{ServerName: "netpath.test", RootCAs: pool, NextProtos: []string{"netpath-test"}},
		listener:  listener,
	}
}

// ask writes one byte and returns the address the server reports.
func ask(t *testing.T, stream *quic.Stream) string {
	t.Helper()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := stream.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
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

// askUntilMoved asks until the server reports an address other than old, as
// it switches paths after validating the new one.
func askUntilMoved(t *testing.T, stream *quic.Stream, old string) string {
	t.Helper()
	got := old
	for range 20 {
		if got = ask(t, stream); got != old {
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
	return got
}

func TestQUICConnMigrate(t *testing.T) {
	server := startQUICServer(t)
	faults := hookPaths(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := DialQUIC(ctx, server.addr, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	var kicks atomic.Int32
	conn.OnWriteError(func() { kicks.Add(1) })
	stream, err := conn.Conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)

	// A write error on the active path is hidden and reported.
	faults()[0].fail(syscallError(syscall.ENETDOWN), nil)
	go func() {
		time.Sleep(100 * time.Millisecond)
		faults()[0].fail(nil, nil)
	}()
	if got := ask(t, stream); got != first {
		t.Fatalf("server saw %s, then %s", first, got)
	}
	if kicks.Load() == 0 {
		t.Fatal("no write error was reported")
	}

	if err := conn.Migrate(ctx, Hint{}); err != nil {
		t.Fatal(err)
	}
	second := askUntilMoved(t, stream, first)
	if first == second {
		t.Fatalf("server still sees %s after the migration", first)
	}
	if conn.Conn.Context().Err() != nil {
		t.Fatal("connection closed")
	}
	// The retired path fails reads; the connection survives.
	faults()[0].fail(syscallError(syscall.ENETDOWN), syscallError(syscall.ENETDOWN))
	if got := ask(t, stream); got != second {
		t.Fatalf("server sees %s, want %s", got, second)
	}

	// A probe that is never answered leaves the connection on its path and
	// closes nothing early.
	dropNext := func(c *pathConn) { c.raw = &faultyRaw{rawSocket: c.raw}; c.raw.(*faultyRaw).drop.Store(true) }
	pathHook.Store(&dropNext)
	start := time.Now()
	if err := conn.Migrate(ctx, Hint{}); err == nil {
		t.Fatal("migrated over a black hole")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("failed probe took %v", elapsed)
	}
	if got := ask(t, stream); got != second {
		t.Fatalf("after a failed probe the server sees %s, want %s", got, second)
	}
	pathHook.Store(nil)

	// MaxPaths bounds the sockets.
	for conn.paths() < MaxPaths {
		if err := conn.Migrate(ctx, Hint{}); err != nil {
			t.Fatalf("migration with %d paths: %v", conn.paths(), err)
		}
	}
	if err := conn.Migrate(ctx, Hint{}); !errors.Is(err, ErrMigrationUnsupported) {
		t.Fatalf("migration beyond MaxPaths returned %v", err)
	}
	ask(t, stream)
	// A path without the server's family cannot be used.
	if err := conn.Migrate(ctx, Hint{Available: true, Flags: FlagIPv6}); !errors.Is(err, ErrMigrationUnsupported) {
		t.Fatalf("migration to an IPv6-only path returned %v", err)
	}
	if kicks.Load() == 0 {
		t.Fatal("no write error was reported")
	}

	conn.mu.Lock()
	sockets := append([]*pathConn(nil), conn.sockets...)
	conn.mu.Unlock()
	_ = conn.Close(0, "")
	for i, socket := range sockets {
		if !socket.isClosed() {
			t.Fatalf("socket %d stayed open after Close", i)
		}
	}
}

func TestQUICConnProbeCancelledWithConnection(t *testing.T) {
	server := startQUICServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := DialQUIC(ctx, server.addr, Hint{}, server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(0, "")
	drop := func(c *pathConn) { f := &faultyRaw{rawSocket: c.raw}; f.drop.Store(true); c.raw = f }
	pathHook.Store(&drop)
	defer pathHook.Store(nil)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = conn.Conn.CloseWithError(0, "")
	}()
	start := time.Now()
	if err := conn.Migrate(ctx, Hint{}); err == nil {
		t.Fatal("migrated a closed connection")
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("probe ran %v after the connection closed", elapsed)
	}
}

func TestSwapConn(t *testing.T) {
	server := startQUICServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	swap, err := ListenSwap(server.addr, Hint{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := any(swap).(interface {
		SyscallConn() (syscall.RawConn, error)
	}); ok {
		t.Fatal("SwapConn exposes SyscallConn")
	}
	transport := &quic.Transport{Conn: swap}
	conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(server.addr), server.tlsConfig, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = conn.CloseWithError(0, "")
		_ = transport.Close()
		_ = swap.Close()
	}()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := ask(t, stream)
	if err := swap.Swap(Hint{}); err != nil {
		t.Fatal(err)
	}
	second := askUntilMoved(t, stream, first)
	if first == second {
		t.Fatal("server did not follow the swap")
	}
	if err := swap.Swap(Hint{Available: true, Flags: FlagIPv6}); !errors.Is(err, ErrMigrationUnsupported) {
		t.Fatalf("swap to an IPv6-only path returned %v", err)
	}

	// A packet to the replaced socket is still delivered.
	raw, err := ListenSwap(server.addr, Hint{})
	if err != nil {
		t.Fatal(err)
	}
	rawOld := raw.socket()
	if err := raw.Swap(Hint{}); err != nil {
		t.Fatal(err)
	}
	direct, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(rawOld.LocalAddr().(*net.UDPAddr).Port))))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if _, err := direct.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := raw.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "late" {
		t.Fatalf("read from the replaced socket: %q, %v", buf[:n], err)
	}
	// SetReadDeadline unblocks a waiting ReadFrom.
	_ = raw.SetReadDeadline(time.Time{})
	result := make(chan error, 1)
	go func() {
		_, _, err := raw.ReadFrom(buf)
		result <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = raw.SetReadDeadline(time.Now())
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ReadFrom returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetReadDeadline did not unblock ReadFrom")
	}
	_ = raw.Close()
	if _, _, err := raw.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom after Close returned %v", err)
	}
	ask(t, stream)
}

func TestDialTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("ok"))
			conn.Close()
		}
	}()
	conn, err := DialTCP(t.Context(), listener.Addr().(*net.TCPAddr).AddrPort(), Hint{Available: true, Index: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, _ := io.ReadAll(conn)
	if string(got) != "ok" {
		t.Fatalf("read %q", got)
	}
}

// scriptedRaw fails the first reads with the given errors, then returns
// data; a trailing nil error repeats EHOSTUNREACH forever.
type scriptedRaw struct {
	rawSocket
	errs  []error
	calls atomic.Int32
}

func (s *scriptedRaw) ReadFrom(b []byte) (int, net.Addr, error) {
	call := int(s.calls.Add(1))
	if len(s.errs) > 0 && s.errs[len(s.errs)-1] == nil {
		return 0, nil, syscallError(syscall.EHOSTUNREACH)
	}
	if call <= len(s.errs) {
		return 0, nil, s.errs[call-1]
	}
	return copy(b, "data"), nil, nil
}

// Moved from wg: transient errors are retried, the first at once and later
// ones after transientBackoff, and closing the socket ends the backoff.
func TestPathConnReadBackoff(t *testing.T) {
	transient := []error{
		syscallError(syscall.ECONNREFUSED), syscallError(syscall.EHOSTUNREACH),
		syscallError(syscall.ENETUNREACH), syscallError(syscall.ENETDOWN),
	}
	conn, err := listenPath(netip.MustParseAddrPort("127.0.0.1:9"), Hint{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	base := conn.raw
	conn.raw = &scriptedRaw{rawSocket: base, errs: transient}
	buffer := make([]byte, 16)
	start := time.Now()
	n, _, err := conn.ReadFrom(buffer)
	elapsed := time.Since(start)
	if err != nil || string(buffer[:n]) != "data" {
		t.Fatalf("read returned %q, %v", buffer[:n], err)
	}
	if want := time.Duration(len(transient)-1) * transientBackoff; elapsed < want {
		t.Fatalf("%d consecutive transient errors took only %v, want at least %v", len(transient), elapsed, want)
	}
	for _, passed := range []error{net.ErrClosed, os.ErrDeadlineExceeded} {
		conn.raw = &scriptedRaw{rawSocket: base, errs: []error{passed}}
		if _, _, err := conn.ReadFrom(buffer); !errors.Is(err, passed) {
			t.Fatalf("read returned %v, want %v", err, passed)
		}
	}

	persistent := &scriptedRaw{rawSocket: base, errs: []error{nil}}
	conn.raw = persistent
	result := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 16))
		result <- err
	}()
	time.Sleep(350 * time.Millisecond)
	// About four reads, not a busy loop.
	if n := persistent.calls.Load(); n < 2 || n > 6 {
		t.Fatalf("%d reads in 350 ms of persistent errors", n)
	}
	_ = conn.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read returned %v after close", err)
		}
	case <-time.After(time.Second):
		t.Fatal("backoff did not stop when the socket closed")
	}
}
