package exempt

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// The direct path: flows to pool addresses are terminated by the direct stack and re-dialled from provider sockets,
// which the system never routes into the tunnel.

const (
	maxDialAttempts = 3
	udpReceiveQueue = 64
)

var (
	errUnmapped    = errors.New("address is not an exempt name")
	errBlockedPort = errors.New("port is not relayed directly")
	errNoRoute     = errors.New("no usable address on this network")
)

// directHint is the current path without an interface binding: with includeAllNetworks the system only lets the
// provider use the default interface.
func (d *Director) directHint() netpath.Hint {
	hint := d.hint()
	hint.Index = 0
	return hint
}

// candidates returns the real addresses to try for a pool address, best first: the family order of the answer,
// restricted to families the current path supports.
func (d *Director) candidates(pool netip.Addr) (string, []netip.Addr, error) {
	name, real, fresh, ok := d.pool.Lookup(pool)
	if !ok || !d.match(name) {
		return "", nil, errUnmapped
	}
	if !fresh {
		d.refresh(name)
	}
	hint := d.hint()
	var out []netip.Addr
	for _, addr := range real {
		if neverDirect(addr) || d.isServer(addr) { // the relay's own entrances stay in the tunnel's hands
			continue
		}
		if hint.Available && !hint.Supports(addr) {
			continue
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return name, nil, errNoRoute
	}
	return name, out, nil
}

func (d *Director) openTCP(ctx context.Context, address string) (net.Conn, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, errUnmapped
	}
	if target.Port() == 53 || target.Port() == 853 {
		return nil, errBlockedPort
	}
	pool := target.Addr().Unmap()
	_, addrs, err := d.candidates(pool)
	if err != nil {
		if errors.Is(err, errNoRoute) {
			d.noteDial(false)
		}
		return nil, err
	}
	var lastErr error = errNoRoute
	for i, addr := range addrs {
		if i == maxDialAttempts {
			break
		}
		conn, dialErr := netpath.DialTCP(ctx, netip.AddrPortFrom(addr, target.Port()), d.directHint())
		if dialErr != nil {
			lastErr = dialErr
			if ctx.Err() != nil {
				break
			}
			continue
		}
		d.noteDial(true)
		d.directFlows.Add(1)
		guarded := newGuardConn(conn, d.match, func() { d.guardResets.Add(1) })
		tracked := &trackedConn{guardConn: guarded, pool: d.pool, addr: pool, real: addr}
		if !d.pool.Track(pool, tracked) {
			_ = guarded.Close()
			return nil, errUnmapped
		}
		if d.isServer(addr) {
			// SetServers made addr an entrance after candidates: checked once tracked, so either its sweep closes
			// this flow or this check sees the new set.
			_ = tracked.Close()
			lastErr = errNoRoute
			continue
		}
		return tracked, nil
	}
	d.noteDial(false)
	return nil, lastErr
}

// trackedConn removes itself from the pool when closed.
type trackedConn struct {
	*guardConn
	pool *Pool
	addr netip.Addr
	real netip.Addr // the address dialed, for SetServers' sweep
	once sync.Once
}

func (c *trackedConn) realAddr() netip.Addr { return c.real }

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.pool.Untrack(c.addr, c) })
	return c.guardConn.Close()
}

func (d *Director) openUDP() (tunnel.UDPSession, error) {
	return &directUDP{d: d, packets: make(chan udpDatagram, udpReceiveQueue), done: make(chan struct{})}, nil
}

type udpDatagram struct {
	payload []byte
	from    string
}

// directUDP relays one local UDP flow to one real address, chosen on the first datagram and kept for the flow
// (QUIC and most UDP protocols need a stable peer).
type directUDP struct {
	d       *Director
	mu      sync.Mutex
	conn    *net.UDPConn
	pool    netip.AddrPort
	real    netip.Addr // the address dialed, for SetServers' sweep
	packets chan udpDatagram
	done    chan struct{}
	closed  bool
}

func (u *directUDP) Send(payload []byte, address string) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return errUnmapped
	}
	port := target.Port()
	if port == 53 || port == 853 || port == 443 || port == 3478 || port == 5349 || isSTUN(payload) {
		return errBlockedPort
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return errClosed
	}
	if u.conn == nil {
		pool := target.Addr().Unmap()
		_, addrs, err := u.d.candidates(pool)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(u.d.ctx, 5*time.Second)
		conn, err := netpath.DialUDP(ctx, netip.AddrPortFrom(addrs[0], port), u.d.directHint())
		cancel()
		if err != nil {
			u.d.noteDial(false)
			return err
		}
		u.real = addrs[0]
		if !u.d.pool.Track(pool, u) {
			_ = conn.Close()
			return errUnmapped
		}
		if u.d.isServer(addrs[0]) { // as in openTCP: checked once tracked
			u.d.pool.Untrack(pool, u)
			_ = conn.Close()
			return errNoRoute
		}
		u.d.noteDial(true)
		u.d.directFlows.Add(1)
		u.conn = conn
		u.pool = netip.AddrPortFrom(pool, port)
		go u.receive(conn, u.pool.String())
	} else if netip.AddrPortFrom(target.Addr().Unmap(), port) != u.pool {
		return errUnmapped
	}
	_, err = u.conn.Write(payload)
	return err
}

func (u *directUDP) receive(conn *net.UDPConn, from string) {
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		datagram := udpDatagram{payload: append([]byte(nil), buf[:n]...), from: from}
		select {
		case u.packets <- datagram:
		case <-u.done:
			return
		default:
		}
	}
}

func (u *directUDP) Receive(ctx context.Context) ([]byte, string, error) {
	select {
	case datagram := <-u.packets:
		return datagram.payload, datagram.from, nil
	case <-u.done:
		return nil, "", errClosed
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

func (u *directUDP) realAddr() netip.Addr {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.real
}

func (u *directUDP) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil
	}
	u.closed = true
	close(u.done)
	if u.conn != nil {
		u.d.pool.Untrack(u.pool.Addr(), u)
		return u.conn.Close()
	}
	return nil
}
