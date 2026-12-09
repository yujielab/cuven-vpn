package cuventransport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// UDP termination (UDP-TERM, docs/design/UDP-TERM.md), the relay's outbound side: the relay sends an authorized
// session's UDP datagrams to their destinations from its own sockets and reads back the replies. This file holds what
// does not depend on the wire format: the egress policy, the per-session caps and the flows (a connected socket each,
// NAT-like, closed when idle or when the session ends), behind UDPTermEgress, which the carrier's handler calls per
// flow:
//
//	flow, err := hub.udpTerm.Open(ctx, session, destination) // ErrUDPTermPolicy: 403; ErrUDPTermLimit: 503; else 502
//	flow.WriteToDestination(payload)                          // a datagram over a cap is dropped (nil error)
//	n, err := flow.ReadFromDestination(buf)                   // net.ErrClosed once idle or the session ended
//	flow.Close()
//
// Nothing here blocks one flow on another: a datagram over a cap is dropped and counted, never queued. Nothing here
// logs: denials and drops are only counted in RelayCounters.

// UDPTermEgress opens terminated UDP flows toward destinations (UDP-TERM). The default (RelayConfig.UDPTermEgress
// nil) is udp_term_egress.go's: TCP-TERM's and Rome's egress rules, blocked reflection ports, per-session and
// relay-wide caps, idle timeouts, a connected UDP socket from the exit address.
type UDPTermEgress interface {
	// Open admits one flow of session to dst and returns its socket. It refuses with an error wrapping
	// ErrUDPTermPolicy (403) or ErrUDPTermLimit (503); any other error answers 502.
	Open(ctx context.Context, session UDPTermSession, dst netip.AddrPort) (UDPTermFlow, error)
}

// UDPTermSession identifies the carrier session a flow belongs to (for per-session limits and accounting).
type UDPTermSession interface {
	ID() uint64            // unique per carrier session for the relay's life
	Done() <-chan struct{} // closed when the carrier session ends
}

// UDPTermFlow is one flow's socket toward its destination.
type UDPTermFlow interface {
	// WriteToDestination sends one datagram. A rate limit may drop it (nil error: a UDP loss).
	WriteToDestination(p []byte) error
	// ReadFromDestination reads one datagram from the destination only (other sources are filtered).
	ReadFromDestination(p []byte) (int, error)
	// Close frees the flow's place and its socket.
	Close() error
}

var (
	// ErrUDPTermPolicy: the egress policy refuses the destination (403).
	ErrUDPTermPolicy = errors.New("udp termination: destination prohibited")
	// ErrUDPTermLimit: a flow cap refuses the flow (503: the client falls back to WireGuard).
	ErrUDPTermLimit = errors.New("udp termination: flow limit")

	errUDPTermProhibited = ErrUDPTermPolicy
	errUDPTermLimit      = ErrUDPTermLimit
	errUDPTermClosed     = errors.New("udp termination: session closed")
	errUDPTermDial       = errors.New("udp termination: cannot open a socket")
)

// udpTermLimits are the per-session caps (against reflection, amplification and floods) and the NAT timeouts.
type udpTermLimits struct {
	// maxFlows is the open flows one session may hold; maxFlowsTotal the open flows of the whole relay (each flow
	// is a socket).
	maxFlows, maxFlowsTotal int
	// newFlows is how fast a session may open flows.
	newFlows sourceLimit
	// packets and bytes are each direction's datagram rate per session; over them a datagram is dropped.
	packets, bytes sourceLimit
	// unanswered is how many datagrams a flow may send in a row without a reply in between: a flood toward a
	// destination that does not answer stops there, while request/response protocols and QUIC (acknowledged every
	// few packets) stay far below it.
	unanswered int64
	// replyRatio and replySlack bound a flow's replies by its requests: at most replySlack + replyRatio × requests
	// datagrams come back, so one small request cannot draw an amplified burst (memcached, chargen, SSDP).
	replyRatio, replySlack int64
	// idle closes a flow that has seen no datagram either way for this long; replied is the same for a flow that
	// has had a reply (conntrack's udp and udp_stream timeouts).
	idle, replied time.Duration
	// maxDatagram is the largest reply accepted; a larger one is dropped.
	maxDatagram int
}

var defaultUDPTermLimits = udpTermLimits{
	maxFlows:      256,
	maxFlowsTotal: 16384,
	newFlows:      sourceLimit{rate: 64, burst: 128},
	packets:       sourceLimit{rate: 30000, burst: 6000},
	bytes:         sourceLimit{rate: 32 << 20, burst: 4 << 20},
	unanswered:    1024,
	replyRatio:    64,
	replySlack:    256,
	idle:          30 * time.Second,
	replied:       120 * time.Second,
	maxDatagram:   4096,
}

// udpTermBlockedPorts are destination ports UDP-TERM never sends to: reflection and amplification services (and
// MS-RPC, NetBIOS, SNMP, RIP, which no device needs to reach across the Internet), and port 0. DNS (53) and NTP (123)
// stay open; the reply ratio bounds their amplification.
var udpTermBlockedPorts = map[uint16]bool{
	0: true, 7: true, 9: true, 13: true, 17: true, 19: true, 37: true, // echo, discard, daytime, qotd, chargen, time
	111: true, 135: true, 137: true, 138: true, 139: true, // portmap, MS-RPC, NetBIOS
	161: true, 162: true, 389: true, 520: true, // SNMP, CLDAP, RIP
	1900: true, 5353: true, 11211: true, // SSDP, mDNS, memcached
}

// udpTerm is the relay-wide state and the default UDPTermEgress: the egress policy, the relay-wide flow count, the
// dialer and the carrier sessions with flows.
type udpTerm struct {
	limits   udpTermLimits
	egress   *egressPolicy
	rome     *romeEgress // the stricter rules: private, shared, documentation and reserved ranges
	counters *RelayCounters
	flows    atomic.Int64 // open flows, relay-wide
	now      func() time.Time
	// dial opens a connected UDP socket to a destination, bound to the exit address of its family when set.
	dial func(destination netip.AddrPort) (*net.UDPConn, error)
	// tick is how often each session's janitor looks for idle flows; 0: no janitor (tests call reap).
	tick time.Duration
	// sessions are the carrier sessions with flows, by UDPTermSession.ID.
	mu       sync.Mutex
	sessions map[uint64]*udpTermSession
}

func newUDPTerm(egress *egressPolicy, exits []netip.Addr, counters *RelayCounters) *udpTerm {
	return &udpTerm{
		limits:   defaultUDPTermLimits,
		egress:   egress,
		rome:     &romeEgress{own: egress},
		counters: counters,
		now:      time.Now,
		dial:     udpExitDialer(exits),
		tick:     time.Second,
		sessions: map[uint64]*udpTermSession{},
	}
}

// Open implements UDPTermEgress: a carrier session's state is made on its first flow and ends, every flow closed,
// when session.Done closes.
func (u *udpTerm) Open(ctx context.Context, session UDPTermSession, dst netip.AddrPort) (UDPTermFlow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := session.ID()
	u.mu.Lock()
	s := u.sessions[id]
	if s == nil {
		select {
		case <-session.Done():
			u.mu.Unlock()
			return nil, errUDPTermClosed
		default:
		}
		s = u.newSession()
		u.sessions[id] = s
		go func() {
			select {
			case <-session.Done():
			case <-s.done:
			}
			s.close()
			u.mu.Lock()
			if u.sessions[id] == s {
				delete(u.sessions, id)
			}
			u.mu.Unlock()
		}()
	}
	u.mu.Unlock()
	f, err := s.open(dst)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// udpExitDialer dials from the exit address of the destination's family, when one is set (as exitDialer does for
// TCP-TERM).
func udpExitDialer(exits []netip.Addr) func(netip.AddrPort) (*net.UDPConn, error) {
	return func(destination netip.AddrPort) (*net.UDPConn, error) {
		var local *net.UDPAddr
		for _, exit := range exits {
			if exit.Unmap().Is4() == destination.Addr().Unmap().Is4() {
				local = &net.UDPAddr{IP: exit.Unmap().AsSlice()}
			}
		}
		return net.DialUDP("udp", local, net.UDPAddrFromAddrPort(destination))
	}
}

// allowed reports whether a flow may go to destination: TCP-TERM's table (egress.go: the WireGuard forward rules,
// the host's own addresses, failing closed), Rome's stricter rules (no private, shared, loopback, link-local,
// documentation or reserved ranges, including IPv4 inside IPv6) and the blocked ports. Prefixes in the lab exemption
// (RelayConfig.EgressAllow, CUVEN_LAB_EGRESS_ALLOW in the field lab's build) skip the address rules, not the ports.
func (u *udpTerm) allowed(destination netip.AddrPort) bool {
	addr := destination.Addr().Unmap()
	if udpTermBlockedPorts[destination.Port()] || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if u.egress.exempt(addr) {
		return true
	}
	return u.egress.allowed(destination) && u.rome.allowed(destination.Addr(), destination.Port(), false)
}

// udpTermSession is one carrier session's flows.
type udpTermSession struct {
	term *udpTerm
	mu   sync.Mutex
	// Guarded by mu:
	flows              map[*udpTermFlow]struct{}
	closed             bool
	janitor            bool
	newFlows           tokenBucket
	upPackets, upBytes tokenBucket
	dnPackets, dnBytes tokenBucket
	done               chan struct{} // closed by close
}

func (u *udpTerm) newSession() *udpTermSession {
	return &udpTermSession{term: u, flows: map[*udpTermFlow]struct{}{}, done: make(chan struct{})}
}

// udpTermFlow is one destination of a session: a connected socket and its accounting.
type udpTermFlow struct {
	session     *udpTermSession
	destination netip.AddrPort
	conn        *net.UDPConn
	last        atomic.Int64 // Unix nanoseconds of the last datagram either way
	replied     atomic.Bool
	scratch     []byte // ReadFromDestination's buffer when the caller's could not show an oversize reply
	// Guarded by session.mu:
	unanswered        int64 // requests since the last reply
	requests, replies int64
	closed            bool
}

// open admits a flow to destination. errUDPTermProhibited: the egress policy; errUDPTermLimit: a cap (the flow
// count or the rate of new flows); errUDPTermDial: no socket; errUDPTermClosed: the session ended.
func (s *udpTermSession) open(destination netip.AddrPort) (*udpTermFlow, error) {
	u := s.term
	if !u.allowed(destination) {
		u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermRefused })
		return nil, errUDPTermProhibited
	}
	if err := s.reserve(); err != nil {
		return nil, err
	}
	conn, err := u.dial(netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port()))
	if err != nil {
		s.unreserve()
		u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermDialFailed })
		return nil, errUDPTermDial
	}
	if udpReachedSelf(conn) && !u.egress.exempt(destination.Addr()) {
		// An own address that appeared between the egress policy's refreshes (R1, as TCP-TERM's reachedSelf).
		conn.Close()
		s.unreserve()
		u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermRefused })
		return nil, errUDPTermProhibited
	}
	f := &udpTermFlow{session: s, destination: destination, conn: conn}
	f.last.Store(u.now().UnixNano())
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		conn.Close()
		s.unreserve()
		return nil, errUDPTermClosed
	}
	s.flows[f] = struct{}{}
	if !s.janitor && u.tick > 0 {
		s.janitor = true
		go s.reapLoop()
	}
	s.mu.Unlock()
	u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermFlows })
	return f, nil
}

// reserve takes a place in the session's and the relay's flow counts and a new-flow token, or counts the refusal.
// A refusal takes nothing.
func (s *udpTermSession) reserve() error {
	u := s.term
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errUDPTermClosed
	}
	if len(s.flows) >= u.limits.maxFlows || s.newFlows.fill(u.now(), u.limits.newFlows) < 1 {
		u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermFlowLimited })
		return errUDPTermLimit
	}
	if u.flows.Add(1) > int64(u.limits.maxFlowsTotal) {
		u.flows.Add(-1)
		u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermFlowLimited })
		return errUDPTermLimit
	}
	s.newFlows.tokens--
	return nil
}

func (s *udpTermSession) unreserve() { s.term.flows.Add(-1) }

// udpReachedSelf reports whether conn's local and remote IPs are the same: the destination is one of the host's
// own addresses.
func udpReachedSelf(conn *net.UDPConn) bool {
	local, lok := conn.LocalAddr().(*net.UDPAddr)
	remote, rok := conn.RemoteAddr().(*net.UDPAddr)
	if !lok || !rok {
		return false
	}
	return local.AddrPort().Addr().Unmap() == remote.AddrPort().Addr().Unmap()
}

// WriteToDestination sends one datagram of the client's toward the flow's destination, or drops it over a cap
// (nil: a UDP loss, counted). It never waits for tokens. net.ErrClosed: the flow is closed.
func (f *udpTermFlow) WriteToDestination(payload []byte) error {
	_, err := f.send(payload)
	return err
}

// send is WriteToDestination, also reporting whether the datagram went.
func (f *udpTermFlow) send(payload []byte) (bool, error) {
	if f.isClosed() {
		return false, net.ErrClosed
	}
	if !f.request(len(payload)) {
		return false, nil
	}
	if _, err := f.conn.Write(payload); err != nil {
		f.session.term.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermDroppedUp })
		if errors.Is(err, net.ErrClosed) {
			return false, net.ErrClosed
		}
		return false, nil // ICMP after an earlier datagram (ECONNREFUSED), a full buffer: a UDP loss
	}
	return true, nil
}

// request accounts one outbound datagram of n bytes and reports whether it may go.
func (f *udpTermFlow) request(n int) bool {
	s := f.session
	u := s.term
	now := u.now()
	s.mu.Lock()
	ok := !f.closed && f.unanswered < u.limits.unanswered && take(&s.upPackets, &s.upBytes, now, u.limits, n)
	if ok {
		f.unanswered++
		f.requests++
	}
	s.mu.Unlock()
	if !ok {
		u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermDroppedUp })
		return false
	}
	f.last.Store(now.UnixNano())
	return true
}

// reply accounts one inbound datagram of n bytes and reports whether it may go to the client.
func (f *udpTermFlow) reply(n int) bool {
	s := f.session
	u := s.term
	now := u.now()
	s.mu.Lock()
	ok := !f.closed && n <= u.limits.maxDatagram && f.replies < u.limits.replySlack+u.limits.replyRatio*f.requests &&
		take(&s.dnPackets, &s.dnBytes, now, u.limits, n)
	if ok {
		f.unanswered = 0
		f.replies++
	}
	s.mu.Unlock()
	if !ok {
		u.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermDroppedDown })
		return false
	}
	f.replied.Store(true)
	f.last.Store(now.UnixNano())
	return true
}

// take takes one packet and n bytes from a direction's buckets if both have them; a refusal takes neither.
func take(packets, bytes *tokenBucket, now time.Time, l udpTermLimits, n int) bool {
	if packets.fill(now, l.packets) < 1 || bytes.fill(now, l.bytes) < float64(n) {
		return false
	}
	packets.tokens--
	bytes.tokens -= float64(n)
	return true
}

// ReadFromDestination returns the next admitted reply: replies over a cap (the session's rate, the reply ratio),
// longer than limits.maxDatagram or than p are dropped, counted, and reading goes on. A connected socket only
// receives from its destination. ICMP errors (ECONNREFUSED) do not end the flow; the idle timeout does. An error
// wrapping net.ErrClosed: the flow was closed (idle, the session ended, Close). One reader at a time.
func (f *udpTermFlow) ReadFromDestination(p []byte) (int, error) {
	buf := p
	if len(p) <= f.session.term.limits.maxDatagram {
		// Read one byte more than any admitted reply, so an oversize one shows (a read truncates to len(buf)).
		if f.scratch == nil {
			f.scratch = make([]byte, f.session.term.limits.maxDatagram+1)
		}
		buf = f.scratch
	}
	for {
		n, err := f.conn.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || f.isClosed() {
				return 0, net.ErrClosed
			}
			continue
		}
		if n > len(p) && n <= f.session.term.limits.maxDatagram {
			f.session.term.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermDroppedDown })
			continue
		}
		if !f.reply(n) {
			continue
		}
		if len(buf) != len(p) {
			copy(p, buf[:n])
		}
		return n, nil
	}
}

func (f *udpTermFlow) isClosed() bool {
	f.session.mu.Lock()
	defer f.session.mu.Unlock()
	return f.closed
}

// Close implements UDPTermFlow.
func (f *udpTermFlow) Close() error {
	f.close()
	return nil
}

// close ends the flow: its socket closes and its reader returns. Closing twice is harmless.
func (f *udpTermFlow) close() {
	s := f.session
	s.mu.Lock()
	if f.closed {
		s.mu.Unlock()
		return
	}
	f.closed = true
	delete(s.flows, f)
	s.mu.Unlock()
	s.unreserve()
	f.conn.Close()
}

// reap closes the flows idle at now: no datagram for limits.idle, or limits.replied for a flow that had replies.
// It returns how many it closed.
func (s *udpTermSession) reap(now time.Time) int {
	l := s.term.limits
	s.mu.Lock()
	var idle []*udpTermFlow
	for f := range s.flows {
		timeout := l.idle
		if f.replied.Load() {
			timeout = l.replied
		}
		if now.Sub(time.Unix(0, f.last.Load())) >= timeout {
			idle = append(idle, f)
		}
	}
	s.mu.Unlock()
	for _, f := range idle {
		f.close()
	}
	s.term.counters.addN(func(c *RelayCounters) *atomic.Uint64 { return &c.UDPTermIdleReaped }, uint64(len(idle)))
	return len(idle)
}

func (s *udpTermSession) reapLoop() {
	t := time.NewTicker(s.term.tick)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.reap(s.term.now())
		}
	}
}

// close ends the session: every flow closes, and open refuses from then on. Closing twice is harmless.
func (s *udpTermSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.done)
	flows := make([]*udpTermFlow, 0, len(s.flows))
	for f := range s.flows {
		flows = append(flows, f)
	}
	s.mu.Unlock()
	for _, f := range flows {
		f.close()
	}
}

// openFlows is the session's open flow count.
func (s *udpTermSession) openFlows() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.flows)
}
