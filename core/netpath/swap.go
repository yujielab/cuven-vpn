package netpath

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

const (
	swapQueueSize = 256
	// swapLinger is how long a replaced socket keeps delivering packets.
	swapLinger = 3 * time.Second
	// swapBufferSize holds any UDP payload quic-go accepts.
	swapBufferSize = 1500 + 100
)

var swapBuffers = sync.Pool{New: func() any { return new([swapBufferSize]byte) }}

type swapPacket struct {
	buf  *[swapBufferSize]byte
	n    int
	from net.Addr
}

// SwapConn is a net.PacketConn whose socket can be replaced: writes go
// through the current socket and reads come from every socket still open. It
// deliberately lacks SyscallConn, so quic-go sets no DF bit, runs no path MTU
// discovery and sends packets of at most 1280 bytes; a swap to a path with a
// smaller MTU then cannot lose traffic.
type SwapConn struct {
	remote netip.AddrPort

	mu       sync.Mutex
	current  *pathConn
	on       Hint // The path current was opened on (On).
	sockets  map[*pathConn]struct{}
	onWrite  func()
	readBuf  int
	writeBuf int
	closed   bool

	queue    chan swapPacket
	closing  chan struct{}
	deadline deadlineTimer
	readers  sync.WaitGroup
}

// ListenSwap opens the first socket for remote's family on hint's interface.
func ListenSwap(remote netip.AddrPort, hint Hint) (*SwapConn, error) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	socket, err := listenPath(remote, hint)
	if err != nil {
		return nil, err
	}
	c := &SwapConn{
		remote:  remote,
		current: socket,
		on:      hint,
		sockets: map[*pathConn]struct{}{socket: {}},
		queue:   make(chan swapPacket, swapQueueSize),
		closing: make(chan struct{}),
	}
	c.deadline.init()
	c.startReader(socket)
	return c, nil
}

func (c *SwapConn) startReader(socket *pathConn) {
	c.readers.Add(1)
	go func() {
		defer c.readers.Done()
		for {
			buf := swapBuffers.Get().(*[swapBufferSize]byte)
			n, from, err := socket.ReadFrom(buf[:])
			if err != nil {
				swapBuffers.Put(buf)
				if errors.Is(err, os.ErrDeadlineExceeded) {
					continue
				}
				return
			}
			select {
			case c.queue <- swapPacket{buf: buf, n: n, from: from}:
			default:
				// A full queue drops, as a full socket buffer would.
				swapBuffers.Put(buf)
			}
		}
	}()
}

// On returns the path the current socket was opened on.
func (c *SwapConn) On() Hint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.on
}

// Swap opens a socket on hint's interface and sends through it from now on.
// The previous socket keeps delivering packets for three seconds. It returns
// ErrMigrationUnsupported when the path cannot reach the server's family.
func (c *SwapConn) Swap(hint Hint) error {
	if !hint.Supports(c.remote.Addr()) {
		return ErrMigrationUnsupported
	}
	socket, err := listenPath(c.remote, hint)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = socket.Close()
		return net.ErrClosed
	}
	if c.readBuf > 0 {
		_ = socket.SetReadBuffer(c.readBuf)
	}
	if c.writeBuf > 0 {
		_ = socket.SetWriteBuffer(c.writeBuf)
	}
	old := c.current
	c.current = socket
	c.on = hint
	c.sockets[socket] = struct{}{}
	socket.setWriteErrorHandler(c.onWrite)
	c.startReader(socket)
	c.mu.Unlock()
	old.retire()
	time.AfterFunc(swapLinger, func() {
		c.mu.Lock()
		delete(c.sockets, old)
		c.mu.Unlock()
		_ = old.Close()
	})
	return nil
}

// OnWriteError sets the function called when a write on the current socket
// fails because the path is gone. It must not block.
func (c *SwapConn) OnWriteError(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onWrite = f
	c.current.setWriteErrorHandler(f)
}

func (c *SwapConn) socket() *pathConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

// ReadFrom returns the next packet from any socket.
func (c *SwapConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-c.closing:
		return 0, nil, net.ErrClosed
	default:
	}
	select {
	case packet := <-c.queue:
		n := copy(b, packet.buf[:packet.n])
		swapBuffers.Put(packet.buf)
		return n, packet.from, nil
	case <-c.closing:
		return 0, nil, net.ErrClosed
	case <-c.deadline.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// WriteTo sends through the current socket.
func (c *SwapConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return c.socket().WriteTo(b, addr)
}

// Close closes every socket.
func (c *SwapConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	sockets := make([]*pathConn, 0, len(c.sockets))
	for socket := range c.sockets {
		sockets = append(sockets, socket)
	}
	c.mu.Unlock()
	close(c.closing)
	for _, socket := range sockets {
		_ = socket.Close()
	}
	c.readers.Wait()
	for {
		select {
		case packet := <-c.queue:
			swapBuffers.Put(packet.buf)
		default:
			return nil
		}
	}
}

// LocalAddr is the current socket's address.
func (c *SwapConn) LocalAddr() net.Addr { return c.socket().LocalAddr() }

// SetDeadline sets the read deadline; writes never block.
func (c *SwapConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

// SetReadDeadline unblocks ReadFrom at t.
func (c *SwapConn) SetReadDeadline(t time.Time) error {
	c.deadline.set(t)
	return nil
}

// SetWriteDeadline is accepted and ignored: UDP writes do not block.
func (c *SwapConn) SetWriteDeadline(time.Time) error { return nil }

// SetReadBuffer applies to every socket, present and future.
func (c *SwapConn) SetReadBuffer(bytes int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readBuf = bytes
	var err error
	for socket := range c.sockets {
		if e := socket.SetReadBuffer(bytes); e != nil {
			err = e
		}
	}
	return err
}

// SetWriteBuffer applies to every socket, present and future.
func (c *SwapConn) SetWriteBuffer(bytes int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeBuf = bytes
	var err error
	for socket := range c.sockets {
		if e := socket.SetWriteBuffer(bytes); e != nil {
			err = e
		}
	}
	return err
}

// deadlineTimer is a read deadline that a waiting reader observes.
type deadlineTimer struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired chan struct{}
}

func (d *deadlineTimer) init() { d.expired = make(chan struct{}) }

func (d *deadlineTimer) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.expired
}

func (d *deadlineTimer) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	select {
	case <-d.expired:
		d.expired = make(chan struct{})
	default:
	}
	if t.IsZero() {
		return
	}
	expired := d.expired
	if wait := time.Until(t); wait <= 0 {
		close(expired)
		return
	}
	d.timer = time.AfterFunc(time.Until(t), func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.expired == expired {
			select {
			case <-expired:
			default:
				close(expired)
			}
		}
	})
}
