//go:build fieldlab && advlab

package fieldlab

import (
	"cmp"
	"errors"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
)

// Path is the impairment between a row's client and server: one
// advlab/emulate link per direction, the lab's single impairment library.
type Path struct {
	Name     string
	Up, Down emulate.Config
	// MTU is the path MTU in bytes of IPv4 packet; 0 means DefaultMTU.
	// Bigger packets are dropped without ICMP (a PMTU black hole) and
	// counted, unless Fragment is set.
	MTU int
	// Fragment delivers a packet bigger than MTU as two IPv4 fragments
	// instead: one extra 20-byte header, each fragment crossing the link
	// (and its loss) on its own, the datagram delivered only if both
	// arrive. A packet that needs more than two fragments is dropped.
	Fragment bool
	// ClientLink: the client's own link has the MTU, so its kernel knows it
	// (MSS clamped, local fragmentation or EMSGSIZE); downstream packets above
	// it are dropped without ICMP. This is the access-1400 model; it excludes
	// Fragment. Only a path layer with a client-side link (dns's bridge) can
	// apply it: NewUDPProxy refuses it.
	ClientLink bool
	// Inject is an attacker on the path (A9 security cells): "garbage" sends
	// a random datagram (16-1400 bytes) to each endpoint every InjectEvery
	// from the peer's own address and port (the strongest blind attacker,
	// who knows the 4-tuple); "replay" sends each datagram a second time
	// InjectEvery later (an on-path replayer). "" injects nothing.
	Inject string
	// InjectEvery is the garbage interval or the replay delay (10 ms when
	// zero).
	InjectEvery time.Duration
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
	Oversize   uint64 // datagrams dropped for exceeding the MTU
	Fragmented uint64 // datagrams sent as two fragments (Path.Fragment)
	MaxSize    int    // the largest IPv4 packet seen, delivered or not
}

// ipv4Header is the bytes a second fragment adds.
const ipv4Header = 20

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
	frag   bool

	mu       sync.Mutex
	backends map[netip.AddrPort]*net.UDPConn
	closed   bool
	upMTU    MTUStats
	downMTU  MTUStats
	inject   string
	every    time.Duration
	injected atomic.Uint64
	upQ      *delayQueue
	downQ    *delayQueue
}

// NewUDPProxy listens on a free loopback port and relays to target.
func NewUDPProxy(target netip.AddrPort, path Path, seed uint64) (*UDPProxy, error) {
	if path.ClientLink {
		return nil, errors.New("fieldlab: the UDP proxy has no client-side link; a ClientLink path needs the bridge")
	}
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
		frag:     path.Fragment,
		inject:   path.Inject,
		every:    cmp.Or(path.InjectEvery, 10*time.Millisecond),
		upQ:      newDelayQueue(),
		downQ:    newDelayQueue(),
	}
	go p.readFront()
	if p.inject == "garbage" {
		go p.garbage()
	}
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

// split applies the path MTU to an n-byte datagram in one direction: the
// sizes (in the links' convention, UDP payload bytes) of the one or two
// pieces that cross the link, or nil when it is dropped.
func (p *UDPProxy) split(n int, st *MTUStats) []int {
	size := n + udpIPv4Overhead
	p.mu.Lock()
	defer p.mu.Unlock()
	st.MaxSize = max(st.MaxSize, size)
	if size <= p.mtu {
		return []int{n}
	}
	// The first fragment carries the largest multiple of 8 payload bytes
	// that fits; the second the rest behind its own header.
	first := (p.mtu - ipv4Header) &^ 7
	second := size - ipv4Header - first + ipv4Header
	if !p.frag || second > p.mtu {
		st.Oversize++
		return nil
	}
	st.Fragmented++
	a := first + ipv4Header - udpIPv4Overhead
	return []int{a, n + ipv4Header - a}
}

// cross sends the pieces of a datagram over link and returns when the
// datagram is complete, or false if any piece was dropped.
func (p *UDPProxy) cross(link *emulate.Link, pieces []int, pkt emulate.Packet) (time.Time, bool) {
	var done time.Time
	for _, size := range pieces {
		pkt.Size = size
		at, reason := link.Process(time.Now(), pkt)
		if reason != emulate.Delivered {
			return time.Time{}, false
		}
		if at.After(done) {
			done = at
		}
	}
	return done, true
}

// Injected is the number of datagrams the path's attacker sent.
func (p *UDPProxy) Injected() uint64 { return p.injected.Load() }

// garbage sends random datagrams to every endpoint from its peer's address
// until the proxy closes: to each client from the front socket (the address
// the client sends to) and to the server from that client's backend socket.
func (p *UDPProxy) garbage() {
	r := rand.New(rand.NewPCG(1, 2))
	t := time.NewTicker(p.every)
	defer t.Stop()
	buf := make([]byte, 1400)
	for range t.C {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		backs := make(map[netip.AddrPort]*net.UDPConn, len(p.backends))
		maps.Copy(backs, p.backends)
		p.mu.Unlock()
		for client, back := range backs {
			for _, send := range []func([]byte){
				func(b []byte) { _, _ = p.front.WriteToUDPAddrPort(b, client) },
				func(b []byte) { _, _ = back.Write(b) },
			} {
				n := 16 + r.IntN(len(buf)-16)
				for i := range buf[:n] {
					buf[i] = byte(r.Uint32())
				}
				send(buf[:n])
				p.injected.Add(1)
			}
		}
	}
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
		pieces := p.split(n, &p.upMTU)
		if pieces == nil {
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		at, ok := p.cross(p.up, pieces, p.packet(data, from))
		if !ok {
			continue
		}
		p.upQ.push(at, func() { _, _ = back.Write(data) })
		if p.inject == "replay" {
			p.upQ.push(at.Add(p.every), func() { _, _ = back.Write(data); p.injected.Add(1) })
		}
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
			pieces := p.split(n, &p.downMTU)
			if pieces == nil {
				continue
			}
			data := append([]byte(nil), buf[:n]...)
			at, ok := p.cross(p.down, pieces, p.packet(data, client))
			if !ok {
				continue
			}
			to := net.UDPAddrFromAddrPort(client)
			p.downQ.push(at, func() { _, _ = p.front.WriteToUDP(data, to) })
			if p.inject == "replay" {
				p.downQ.push(at.Add(p.every), func() { _, _ = p.front.WriteToUDP(data, to); p.injected.Add(1) })
			}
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

// delayQueue runs actions at their times, in time order.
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
	// Insert by time, scanning from the tail: a link's own arrivals never
	// decrease, but an injected replay is due later than the originals that
	// follow it, and must not hold them back.
	i := len(q.items)
	for i > 0 && q.items[i-1].at.After(at) {
		i--
	}
	q.items = slices.Insert(q.items, i, delayed{at, act})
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
