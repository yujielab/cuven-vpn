package cuventransport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
)

// DESIGN19 PROBE-1 on the HTTPS/3 port (Mirage 直通 over QUIC, 实验性). mirageQUICConn sits between the relay's UDP
// socket and quic-go. It keeps quic-go's fast path (it is an OOBCapablePacketConn with ReadBatch, so batch reads,
// ECN, packet info and GSO stay on) and looks only at long-header packets from client addresses it has not decided
// yet:
//
//   - A new client's Initial packets are opened (their keys are public, quicinitial) until its ClientHello is
//     complete (at most quicinitial.MaxDatagrams datagrams), then the hello's Mirage token is checked with the TCP
//     port's verifier and the relay's one token cache (a replay is no token).
//   - Valid: the client is the relay's; its held datagrams go to quic-go, and so does everything after.
//   - Strict, no valid token, origin up: the client is spliced. Its held datagrams and every later one go, byte for
//     byte, to the origin's UDP port from a socket of its own, and the origin's answers come back from the relay's
//     port, so a prober talks to the real site's HTTP/3 stack (its Retry, its certificate, its stateless resets).
//   - Compat: nothing is held or diverted; the hello is only checked and counted.
//
// Short-header packets from an address that is not spliced go to quic-go (a device's NAT rebinding or migration
// arrives that way). Decisions are kept per client address for mirageQUICIdle after its last packet. The splice
// bounds are the twin's (twinMaxSplices, twinMaxSplicesIP); beyond them a new client's datagrams are dropped, as on
// a congested path. Undecided clients are bounded by mirageQUICPending; beyond it a new client goes to quic-go
// undecided, as with Mirage off.
//
// Residuals, stated: the origin sees the relay's address (no PROXY header on UDP); a spliced flow takes one extra
// hop; a client that changes address mid-connection after being spliced reaches the relay's quic-go, which answers
// an unknown connection ID as its stack does.

var (
	// mirageQUICIdle forgets a client address's decision after this long without packets in either direction.
	mirageQUICIdle = 2 * time.Minute
	// mirageQUICPendingAge drops an undecided client whose ClientHello did not complete in time.
	mirageQUICPendingAge = 3 * time.Second
	// mirageQUICPending bounds undecided clients (each holds a quicinitial.Assembly, about 6 KiB).
	mirageQUICPending = 512
	// mirageQUICDecided bounds remembered relay decisions; at the bound the table is swept early.
	mirageQUICDecided = 1 << 16
)

var errMirageQUICInvalid = errors.New("mirage: invalid QUIC Initial")

type quicFlowState uint8

const (
	quicFlowPending quicFlowState = iota
	quicFlowRelay
	quicFlowSplice
)

type quicHeld struct {
	data, oob []byte
	addr      net.Addr
}

type quicFlow struct {
	state   quicFlowState
	asm     *quicinitial.Assembly
	held    []quicHeld
	created time.Time
	last    atomic.Int64 // unix nanoseconds of the last packet in either direction
	origin  *net.UDPConn
	bucket  netip.Addr
}

func (f *quicFlow) touch(now time.Time) { f.last.Store(now.UnixNano()) }

// mirageQUICConn is the relay's UDP socket as quic-go sees it with Mirage on the QUIC port.
type mirageQUICConn struct {
	*net.UDPConn
	batch    *ipv4.PacketConn
	mode     MirageMode
	router   *mirageRouter
	counters *RelayCounters
	// origin returns the origin's resolved UDP address and whether splicing is allowed now.
	origin func() (*net.UDPAddr, bool)

	mu        sync.Mutex
	closed    bool
	opener    *quicinitial.Opener
	flows     map[netip.AddrPort]*quicFlow
	pending   int
	splices   int
	perBucket map[netip.Addr]int
	ready     []quicHeld // relay-bound datagrams released from holding, handed to quic-go first
	nextSweep time.Time
	wg        sync.WaitGroup
}

// newMirageQUICConn wraps udp. originAddr is the origin's UDP host:port ("" in compat); active, when set, gates the
// splice on the TCP origin's state (down or wrong certificate: no splice).
func newMirageQUICConn(ctx context.Context, udp *net.UDPConn, mode MirageMode, router *mirageRouter, originAddr string,
	active func() bool, allowPrivate bool, counters *RelayCounters) *mirageQUICConn {
	c := &mirageQUICConn{UDPConn: udp, batch: ipv4.NewPacketConn(udp), mode: mode, router: router, counters: counters,
		opener: quicinitial.NewOpener(), flows: make(map[netip.AddrPort]*quicFlow), perBucket: make(map[netip.Addr]int)}
	var resolved atomic.Pointer[net.UDPAddr]
	resolve := func() {
		a, err := net.ResolveUDPAddr("udp", originAddr)
		if err != nil {
			return
		}
		if ip, ok := netip.AddrFromSlice(a.IP); ok && !allowPrivate && privateOrigin(ip.Unmap()) {
			return // the twin's rule: a private origin would trust the relay's address (-twin-origin-private)
		}
		if udp.LocalAddr() != nil && a.String() == udp.LocalAddr().String() {
			return // the relay's own port
		}
		resolved.Store(a)
	}
	if mode == MirageStrict && originAddr != "" {
		resolve()
		go func() {
			ticker := time.NewTicker(twinCompareEvery)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					resolve()
				}
			}
		}()
	}
	c.origin = func() (*net.UDPAddr, bool) {
		a := resolved.Load()
		if a == nil || (active != nil && !active()) {
			return nil, false
		}
		return a, true
	}
	return c
}

// ReadBatch is what quic-go reads with (it prefers it over wrapping the socket itself): it returns only the
// datagrams that are the relay's, in the messages quic-go gave.
func (c *mirageQUICConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	for {
		c.mu.Lock()
		if len(c.ready) > 0 {
			n := 0
			for n < len(ms) && len(c.ready) > 0 {
				putMessage(&ms[n], c.ready[0])
				c.ready[0] = quicHeld{}
				c.ready = c.ready[1:]
				n++
			}
			c.mu.Unlock()
			return n, nil
		}
		c.mu.Unlock()
		n, err := c.batch.ReadBatch(ms, flags)
		if n == 0 || err != nil {
			return n, err
		}
		now := time.Now()
		kept := 0
		c.mu.Lock()
		for i := range n {
			if c.relayBound(&ms[i], now) {
				if kept != i {
					moveMessage(&ms[kept], &ms[i])
				}
				kept++
			}
		}
		if now.After(c.nextSweep) {
			c.sweepLocked(now)
		}
		c.mu.Unlock()
		if kept > 0 {
			return kept, nil
		}
	}
}

// ReadFrom keeps the plain path consistent for a caller that does not batch.
func (c *mirageQUICConn) ReadFrom(p []byte) (int, net.Addr, error) {
	ms := []ipv4.Message{{Buffers: [][]byte{p}}}
	if _, err := c.ReadBatch(ms, 0); err != nil {
		return 0, nil, err
	}
	return ms[0].N, ms[0].Addr, nil
}

// ReadMsgUDP likewise.
func (c *mirageQUICConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	ms := []ipv4.Message{{Buffers: [][]byte{b}, OOB: oob}}
	if _, err = c.ReadBatch(ms, 0); err != nil {
		return 0, 0, 0, nil, err
	}
	addr, _ = ms[0].Addr.(*net.UDPAddr)
	return ms[0].N, ms[0].NN, ms[0].Flags, addr, nil
}

func putMessage(m *ipv4.Message, h quicHeld) {
	m.N = copy(m.Buffers[0][:cap(m.Buffers[0])], h.data)
	if m.OOB != nil {
		m.NN = copy(m.OOB[:cap(m.OOB)], h.oob)
	}
	m.Addr = h.addr
	m.Flags = 0
}

func moveMessage(dst, src *ipv4.Message) {
	dst.N = copy(dst.Buffers[0][:cap(dst.Buffers[0])], src.Buffers[0][:src.N])
	if dst.OOB != nil {
		dst.NN = copy(dst.OOB[:cap(dst.OOB)], src.OOB[:src.NN])
	}
	dst.Addr, dst.Flags = src.Addr, src.Flags
}

func hold(m *ipv4.Message) quicHeld {
	h := quicHeld{data: append([]byte(nil), m.Buffers[0][:m.N]...), addr: m.Addr}
	if m.NN > 0 {
		h.oob = append([]byte(nil), m.OOB[:m.NN]...)
	}
	return h
}

// relayBound decides one datagram; false means it was held, queued, spliced or dropped.
func (c *mirageQUICConn) relayBound(m *ipv4.Message, now time.Time) bool {
	data := m.Buffers[0][:m.N]
	udpAddr, ok := m.Addr.(*net.UDPAddr)
	if !ok {
		return true
	}
	key := udpAddr.AddrPort()
	key = netip.AddrPortFrom(key.Addr().Unmap(), key.Port())
	if f := c.flows[key]; f != nil {
		f.touch(now)
		switch f.state {
		case quicFlowRelay:
			return true
		case quicFlowSplice:
			_, _ = f.origin.Write(data)
			return false
		default:
			return c.decideLocked(key, f, m, c.opener.Open(data, f.asm))
		}
	}
	if len(data) == 0 || data[0]&0x80 == 0 {
		return true // short header (or nothing): an established connection's, maybe after a NAT rebinding
	}
	if c.closed || c.pending >= mirageQUICPending || len(c.flows) >= mirageQUICDecided+mirageQUICPending {
		return true // undecided: as with Mirage off
	}
	f := &quicFlow{asm: new(quicinitial.Assembly), created: now}
	f.touch(now)
	result := c.opener.Open(data, f.asm)
	if result == quicinitial.NotInitial || result == quicinitial.OtherConnection {
		return true
	}
	c.flows[key] = f
	c.pending++
	return c.decideLocked(key, f, m, result)
}

// decideLocked acts on a pending client's datagram after Open returned result.
func (c *mirageQUICConn) decideLocked(key netip.AddrPort, f *quicFlow, m *ipv4.Message, result quicinitial.Result) bool {
	strict := c.mode == MirageStrict
	switch result {
	case quicinitial.More, quicinitial.NotInitial, quicinitial.OtherConnection:
		if !strict {
			return true
		}
		if len(f.held) < 2*quicinitial.MaxDatagrams {
			f.held = append(f.held, hold(m))
		}
		return false
	}
	var valid bool
	if result == quicinitial.Done {
		valid = c.router.check(f.asm.Hello())
	} else {
		c.router.toDecoy(nil, errMirageQUICInvalid) // counted as a miss
	}
	f.asm.Reset()
	f.asm = nil
	c.pending--
	if valid || !strict {
		return c.toRelayLocked(f, m)
	}
	origin, up := c.origin()
	if !up {
		return c.toRelayLocked(f, m) // the origin is down: the relay's own HTTP/3 answers, as without the splice
	}
	bucket := ipBucket(key.Addr())
	if c.splices >= twinMaxSplices || c.perBucket[bucket] >= twinMaxSplicesIP {
		c.counters.add(func(r *RelayCounters) *atomic.Uint64 { return &r.MirageQUICRefused })
		delete(c.flows, key)
		f.held = nil
		return false
	}
	conn, err := net.DialUDP("udp", nil, origin)
	if err != nil {
		return c.toRelayLocked(f, m)
	}
	c.counters.add(func(r *RelayCounters) *atomic.Uint64 { return &r.MirageQUICSplices })
	f.state, f.origin, f.bucket = quicFlowSplice, conn, bucket
	c.splices++
	c.perBucket[bucket]++
	for _, h := range f.held {
		_, _ = conn.Write(h.data)
	}
	f.held = nil
	_, _ = conn.Write(m.Buffers[0][:m.N])
	c.wg.Add(1)
	go c.answer(f, conn, net.UDPAddrFromAddrPort(key))
	return false
}

// toRelayLocked makes f the relay's. Held datagrams are queued for quic-go with the current one after them, in
// their order; without any the current one passes at once.
func (c *mirageQUICConn) toRelayLocked(f *quicFlow, m *ipv4.Message) bool {
	f.state = quicFlowRelay
	if len(f.held) == 0 {
		return true
	}
	c.ready = append(c.ready, f.held...)
	c.ready = append(c.ready, hold(m))
	f.held = nil
	return false
}

// answer copies the origin's datagrams back to the client from the relay's port until the flow is closed.
func (c *mirageQUICConn) answer(f *quicFlow, origin *net.UDPConn, client *net.UDPAddr) {
	defer c.wg.Done()
	buf := make([]byte, 1<<16)
	for {
		n, err := origin.Read(buf)
		if err != nil {
			return
		}
		f.touch(time.Now())
		_, _ = c.UDPConn.WriteToUDP(buf[:n], client)
	}
}

// sweepLocked forgets idle decisions and stale undecided clients.
func (c *mirageQUICConn) sweepLocked(now time.Time) {
	c.nextSweep = now.Add(time.Second)
	idle := now.Add(-mirageQUICIdle).UnixNano()
	stale := now.Add(-mirageQUICPendingAge)
	for key, f := range c.flows {
		switch {
		case f.state == quicFlowPending && f.created.Before(stale):
			f.asm.Reset()
			c.pending--
			delete(c.flows, key)
		case f.state != quicFlowPending && f.last.Load() < idle:
			c.dropLocked(key, f)
		}
	}
}

func (c *mirageQUICConn) dropLocked(key netip.AddrPort, f *quicFlow) {
	if f.state == quicFlowSplice {
		f.origin.Close()
		c.splices--
		if c.perBucket[f.bucket]--; c.perBucket[f.bucket] <= 0 {
			delete(c.perBucket, f.bucket)
		}
	}
	delete(c.flows, key)
}

// Close closes the socket and every spliced flow.
func (c *mirageQUICConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		for key, f := range c.flows {
			c.dropLocked(key, f)
		}
	}
	c.mu.Unlock()
	err := c.UDPConn.Close()
	c.wg.Wait()
	return err
}
