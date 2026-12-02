//go:build sim

package sim

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// Addr is an endpoint's index on its Path; endpointAddr gives its UDP address: the client 192.0.2.2:50000, the
// relay 192.0.2.1:443 (TEST-NET-1: nothing leaves the process).
type Addr int

func (a Addr) Network() string { return "udp" }
func (a Addr) String() string  { return endpointAddr(int(a)).String() }

var endpointAddrs = [2]netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:50000"), netip.MustParseAddrPort("192.0.2.1:443")}

func endpointAddr(i int) *net.UDPAddr { return net.UDPAddrFromAddrPort(endpointAddrs[i]) }

// endpointQueue bounds an endpoint's receive queue in packets, like a socket buffer.
const endpointQueue = 4096

// Endpoint is one end of a Path as a net.PacketConn. Reads block on a channel, so a reader is durably blocked inside
// a synctest bubble; deadlines run on timers, so they follow virtual time.
type Endpoint struct {
	id   int
	path *Path
	in   chan Packet

	mu       sync.Mutex
	closed   chan struct{}
	deadline time.Time
	// wake is closed and replaced when the read deadline changes.
	wake chan struct{}
}

func newEndpoint(id int, path *Path) *Endpoint {
	return &Endpoint{id: id, path: path, in: make(chan Packet, endpointQueue), closed: make(chan struct{}), wake: make(chan struct{})}
}

func (e *Endpoint) arrive(p Packet) {
	select {
	case e.in <- p:
	case <-e.closed:
	default: // the receive buffer is full: the packet is lost, as on a socket
	}
}

var errDeadline = os.ErrDeadlineExceeded

// ReadFrom implements net.PacketConn.
func (e *Endpoint) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		e.mu.Lock()
		deadline, wake := e.deadline, e.wake
		e.mu.Unlock()
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, nil, errDeadline
			}
			timer = time.NewTimer(d)
			timeout = timer.C
		}
		stop := func() {
			if timer != nil {
				timer.Stop()
			}
		}
		select {
		case p := <-e.in:
			stop()
			return copy(b, p.Data), endpointAddr(p.From), nil
		case <-e.closed:
			stop()
			return 0, nil, net.ErrClosed
		case <-timeout:
			return 0, nil, errDeadline
		case <-wake:
			stop()
		}
	}
}

// WriteTo implements net.PacketConn.
func (e *Endpoint) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-e.closed:
		return 0, net.ErrClosed
	default:
	}
	if !sameAddr(addr, 1-e.id) {
		return 0, errors.New("sim: unknown address")
	}
	e.path.send(e.id, append([]byte(nil), b...))
	return len(b), nil
}

// Close implements net.PacketConn.
func (e *Endpoint) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	select {
	case <-e.closed:
	default:
		close(e.closed)
	}
	return nil
}

// LocalAddr implements net.PacketConn.
func (e *Endpoint) LocalAddr() net.Addr { return endpointAddr(e.id) }

// RemoteAddr is the other end's address.
func (e *Endpoint) RemoteAddr() net.Addr { return endpointAddr(1 - e.id) }

// sameAddr reports whether addr is endpoint i's.
func sameAddr(addr net.Addr, i int) bool {
	switch a := addr.(type) {
	case Addr:
		return int(a) == i
	case *net.UDPAddr:
		return a.AddrPort() == endpointAddrs[i] || netip.AddrPortFrom(a.AddrPort().Addr().Unmap(), a.AddrPort().Port()) == endpointAddrs[i]
	}
	return false
}

// SetDeadline implements net.PacketConn (writes never block).
func (e *Endpoint) SetDeadline(t time.Time) error { return e.SetReadDeadline(t) }

// SetReadDeadline implements net.PacketConn.
func (e *Endpoint) SetReadDeadline(t time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.deadline = t
	close(e.wake)
	e.wake = make(chan struct{})
	return nil
}

// SetWriteDeadline implements net.PacketConn; writes never block.
func (e *Endpoint) SetWriteDeadline(time.Time) error { return nil }
