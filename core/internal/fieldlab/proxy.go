//go:build fieldlab && advlab

package fieldlab

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
)

// Path is the impairment between a row's client and server: one
// advlab/emulate link per direction, the lab's single impairment library.
type Path struct {
	Name     string
	Up, Down emulate.Config
	// MTU is the path MTU in bytes of IPv4 packet; 0 means DefaultMTU.
	// Bigger packets are dropped without ICMP (a black hole) and counted.
	MTU int
}

// DefaultMTU is the path MTU when Path.MTU is zero.
const DefaultMTU = 1500

// udpIPv4Overhead is the IPv4 and UDP header bytes around a datagram.
const udpIPv4Overhead = 28

func (p Path) mtu() int {
	if p.MTU > 0 {
		return p.MTU
	}
	return DefaultMTU
}

// MTUStats are what a proxy's path MTU did in one direction.
type MTUStats struct {
	Oversize uint64 // datagrams dropped for exceeding the MTU
	MaxSize  int    // the largest IPv4 packet seen, delivered or not
}

// UDPProxy relays UDP between clients and one server address through a
// Path, unprivileged: clients send to Addr; for each client address the proxy
// opens its own socket towards the server, so the server sees one peer per
// client. Delivery is in real time, in each link's order.
type UDPProxy struct {
	front  *net.UDPConn
	target *net.UDPAddr
	up     *emulate.Link
	down   *emulate.Link
	mtu    int

	mu       sync.Mutex
	backends map[netip.AddrPort]*net.UDPConn
	closed   bool
	upMTU    MTUStats
	downMTU  MTUStats
	upQ      *delayQueue
	downQ    *delayQueue
}

// NewUDPProxy listens on a free loopback port and relays to target.
func NewUDPProxy(target netip.AddrPort, path Path, seed uint64) (*UDPProxy, error) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	_ = front.SetReadBuffer(8 << 20)
	_ = front.SetWriteBuffer(8 << 20)
	p := &UDPProxy{
		front:    front,
		target:   net.UDPAddrFromAddrPort(target),
		up:       emulate.NewLink(path.Up, seed),
		down:     emulate.NewLink(path.Down, seed^0x5bd1e995),
		backends: map[netip.AddrPort]*net.UDPConn{},
		mtu:      path.mtu(),
		upQ:      newDelayQueue(),
		downQ:    newDelayQueue(),
	}
	go p.readFront()
	return p, nil
}

// Addr is where clients send.
func (p *UDPProxy) Addr() netip.AddrPort { return p.front.LocalAddr().(*net.UDPAddr).AddrPort() }

// MTUStats returns the path MTU's counters for each direction.
func (p *UDPProxy) MTUStats() (up, down MTUStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.upMTU, p.downMTU
}

// fits applies the path MTU to an n-byte datagram in one direction.
func (p *UDPProxy) fits(n int, st *MTUStats) bool {
	size := n + udpIPv4Overhead
	p.mu.Lock()
	defer p.mu.Unlock()
	st.MaxSize = max(st.MaxSize, size)
	if size > p.mtu {
		st.Oversize++
		return false
	}
	return true
}

// MaxLateness is the most any packet was delivered after its scheduled time.
func (p *UDPProxy) MaxLateness() time.Duration { return max(p.upQ.lateness(), p.downQ.lateness()) }

// Stats returns the two links' counters.
func (p *UDPProxy) Stats() (up, down emulate.Stats) { return p.up.Stats(), p.down.Stats() }

func (p *UDPProxy) packet(b []byte, client netip.AddrPort) emulate.Packet {
	q, long := emulate.QUICClassifier(b)
	return emulate.Packet{Size: len(b), QUIC: q, QUICLong: long,
		Flow: emulate.Flow{Proto: emulate.UDP, Client: client, Server: p.target.AddrPort()}}
}

func (p *UDPProxy) readFront() {
	buf := make([]byte, 65535)
	for {
		n, from, err := p.front.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		back, err := p.backend(from)
		if err != nil {
			continue
		}
		if !p.fits(n, &p.upMTU) {
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		at, reason := p.up.Process(time.Now(), p.packet(data, from))
		if reason != emulate.Delivered {
			continue
		}
		p.upQ.push(at, func() { _, _ = back.Write(data) })
	}
}

func (p *UDPProxy) backend(client netip.AddrPort) (*net.UDPConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	if b := p.backends[client]; b != nil {
		return b, nil
	}
	b, err := net.DialUDP("udp4", nil, p.target)
	if err != nil {
		return nil, err
	}
	_ = b.SetReadBuffer(8 << 20)
	_ = b.SetWriteBuffer(8 << 20)
	p.backends[client] = b
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			if !p.fits(n, &p.downMTU) {
				continue
			}
			data := append([]byte(nil), buf[:n]...)
			at, reason := p.down.Process(time.Now(), p.packet(data, client))
			if reason != emulate.Delivered {
				continue
			}
			to := net.UDPAddrFromAddrPort(client)
			p.downQ.push(at, func() { _, _ = p.front.WriteToUDP(data, to) })
		}
	}()
	return b, nil
}

// Close stops the proxy.
func (p *UDPProxy) Close() {
	p.mu.Lock()
	p.closed = true
	for _, b := range p.backends {
		b.Close()
	}
	p.mu.Unlock()
	p.front.Close()
	p.upQ.close()
	p.downQ.close()
}

// delayQueue runs actions at their times, in order (a link's arrival times
// never decrease, so a FIFO suffices).
type delayQueue struct {
	mu     sync.Mutex
	items  []delayed
	wake   chan struct{}
	done   chan struct{}
	closed bool
	late   time.Duration // the largest lateness so far
}

func (q *delayQueue) lateness() time.Duration {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.late
}

type delayed struct {
	at  time.Time
	act func()
}

func newDelayQueue() *delayQueue {
	q := &delayQueue{wake: make(chan struct{}, 1), done: make(chan struct{})}
	go q.run()
	return q
}

func (q *delayQueue) push(at time.Time, act func()) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.items = append(q.items, delayed{at, act})
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *delayQueue) run() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return
		}
		if len(q.items) == 0 {
			q.mu.Unlock()
			select {
			case <-q.wake:
			case <-q.done:
				return
			}
			continue
		}
		next := q.items[0]
		if wait := time.Until(next.at); wait > 0 {
			q.mu.Unlock()
			timer.Reset(wait)
			select {
			case <-timer.C:
			case <-q.wake:
				if !timer.Stop() {
					<-timer.C
				}
			case <-q.done:
				return
			}
			continue
		}
		q.items = q.items[1:]
		q.late = max(q.late, -time.Until(next.at))
		q.mu.Unlock()
		next.act()
	}
}

func (q *delayQueue) close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.done)
	}
	q.mu.Unlock()
}
