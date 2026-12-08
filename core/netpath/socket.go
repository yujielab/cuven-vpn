package netpath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

// bindInterfaces binds new sockets to the hint's interface where the system
// supports it (IP_BOUND_IF on Darwin). Tests may clear it.
var bindInterfaces = true

// transientBackoff is the pause between consecutive failed reads on a live
// path, so a stream of ICMP errors cannot turn a receive loop into a busy
// loop. The first retry is immediate.
const transientBackoff = 100 * time.Millisecond

// rawSocket is what pathConn reads and writes through. The default is the
// socket itself; tests inject errors with their own implementation.
type rawSocket interface {
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
	WriteTo(b []byte, addr net.Addr) (int, error)
	Write(b []byte) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

// udpRaw is the default rawSocket: the UDP socket, with batched reads through
// x/net's packet conn.
type udpRaw struct {
	*net.UDPConn
	batch *ipv4.PacketConn
}

func (r udpRaw) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	return r.batch.ReadBatch(ms, flags)
}

// pathConn is one carrier socket. It embeds the UDP socket so quic-go keeps
// SyscallConn (DF, ECN, GSO), and hides the errors a vanished interface
// causes: writes that fail because the path is gone succeed (QUIC sees loss)
// and report to the write error callback while the path is active, and reads
// retry or, on a retired path, wait for Close instead of failing.
type pathConn struct {
	*net.UDPConn
	raw rawSocket

	onWriteError atomic.Pointer[func()]
	// gone is set once a write failed because the path is gone (eager.go).
	gone    atomic.Bool
	retired atomic.Bool
	// released is set once the OS socket of a retired path was closed
	// (release.go); the pathConn itself stays until Close.
	released  atomic.Bool
	closing   chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// listenPath opens a UDP socket for remote's family on hint's interface.
func listenPath(remote netip.AddrPort, hint Hint) (*pathConn, error) {
	network := "udp6"
	local := &net.UDPAddr{IP: net.IPv6unspecified}
	if remote.Addr().Unmap().Is4() {
		network = "udp4"
		local = &net.UDPAddr{IP: net.IPv4zero}
	}
	open := func(bind bool) (*net.UDPConn, error) {
		config := net.ListenConfig{}
		if bind {
			config.Control = func(_, _ string, raw syscall.RawConn) error {
				return bindToInterface(raw, network == "udp6", hint.Index)
			}
		}
		socket, err := config.ListenPacket(context.Background(), network, local.String())
		if err != nil {
			return nil, err
		}
		return socket.(*net.UDPConn), nil
	}
	bind := bindInterfaces && hint.Index > 0 && canBindInterface
	socket, err := open(bind)
	if err != nil && bind && unboundRetry(err) {
		socket, err = open(false)
	}
	if err != nil {
		return nil, errors.New("open carrier socket")
	}
	conn := newPathConn(socket)
	if hook := pathHook.Load(); hook != nil {
		(*hook)(conn)
	}
	return conn, nil
}

// pathHook, when set by a test, sees every socket listenPath opens.
var pathHook atomic.Pointer[func(*pathConn)]

func newPathConn(socket *net.UDPConn) *pathConn {
	return &pathConn{
		UDPConn: socket,
		raw:     udpRaw{UDPConn: socket, batch: ipv4.NewPacketConn(socket)},
		closing: make(chan struct{}),
	}
}

// unboundRetry reports binding errors after which the socket is opened
// without an interface: the interface vanished or has no address yet.
func unboundRetry(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENXIO) || errors.Is(err, syscall.ENETDOWN)
}

// pathGone reports write errors that mean the path cannot carry packets now;
// QUIC treats the packet as lost and the watchdog is told.
func pathGone(err error) bool {
	for _, errno := range []syscall.Errno{
		syscall.ENETDOWN, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL,
		syscall.ENXIO, syscall.ENOBUFS, syscall.EPERM,
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

func (c *pathConn) writeFailed() {
	if c.retired.Load() {
		return
	}
	c.gone.Store(true)
	if f := c.onWriteError.Load(); f != nil {
		(*f)()
	}
}

func (c *pathConn) setWriteErrorHandler(f func()) {
	if f == nil {
		c.onWriteError.Store(nil)
		return
	}
	c.onWriteError.Store(&f)
}

func (c *pathConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if c.released.Load() {
		return len(b), len(oob), nil
	}
	n, oobn, err := c.raw.WriteMsgUDP(b, oob, addr)
	if err != nil && (pathGone(err) || c.released.Load()) {
		c.writeFailed()
		return len(b), len(oob), nil
	}
	return n, oobn, err
}

func (c *pathConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.released.Load() {
		return len(b), nil
	}
	n, err := c.raw.WriteTo(b, addr)
	if err != nil && (pathGone(err) || c.released.Load()) {
		c.writeFailed()
		return len(b), nil
	}
	return n, err
}

func (c *pathConn) Write(b []byte) (int, error) {
	if c.released.Load() {
		return len(b), nil
	}
	n, err := c.raw.Write(b)
	if err != nil && (pathGone(err) || c.released.Load()) {
		c.writeFailed()
		return len(b), nil
	}
	return n, err
}

// ReadBatch reads like ipv4.PacketConn.ReadBatch, which quic-go uses when a
// conn has it. Closed-socket and deadline errors pass through. Other errors
// are retried on a live path (the first at once, later ones after
// transientBackoff) and on a retired path wait for Close, so they never end
// quic-go's transport.
func (c *pathConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	var n int
	err := c.retryRead(func() error {
		var err error
		n, err = c.raw.ReadBatch(ms, flags)
		if err == nil && n == 0 {
			return errEmptyRead
		}
		return err
	})
	return n, err
}

// ReadFrom reads one datagram with the same error handling as ReadBatch.
func (c *pathConn) ReadFrom(b []byte) (int, net.Addr, error) {
	var n int
	var addr net.Addr
	err := c.retryRead(func() error {
		var err error
		n, addr, err = c.raw.ReadFrom(b)
		return err
	})
	return n, addr, err
}

var errEmptyRead = errors.New("empty read")

func (c *pathConn) retryRead(read func() error) error {
	var backoff *time.Timer
	defer func() {
		if backoff != nil {
			backoff.Stop()
		}
	}()
	for failures := 0; ; failures++ {
		err := read()
		if err != nil && c.released.Load() {
			// The OS socket is gone, but closing the transport would close
			// the connection: wait for Close.
			<-c.closing
			return net.ErrClosed
		}
		if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
		if c.isClosed() {
			return net.ErrClosed
		}
		if c.retired.Load() {
			<-c.closing
			return net.ErrClosed
		}
		if failures == 0 {
			continue
		}
		if backoff == nil {
			backoff = time.NewTimer(transientBackoff)
		} else {
			backoff.Reset(transientBackoff)
		}
		select {
		case <-c.closing:
			return net.ErrClosed
		case <-backoff.C:
		}
	}
}

func (c *pathConn) isClosed() bool {
	select {
	case <-c.closing:
		return true
	default:
		return false
	}
}

// retire marks a path that is no longer used for sending. It stays open for
// late packets until Close.
func (c *pathConn) retire() {
	c.retired.Store(true)
	c.onWriteError.Store(nil)
}

// Close is idempotent.
func (c *pathConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closing)
		c.closeErr = c.UDPConn.Close()
	})
	return c.closeErr
}

// addrPortOf returns addr as a netip.AddrPort, or false.
func addrPortOf(addr net.Addr) (netip.AddrPort, bool) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		ap := a.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	default:
		return netip.AddrPort{}, false
	}
}
