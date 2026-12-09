package romeclient

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/pmtufit"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// D1: UDP flows (spec §7, ROME-CLIENT §3). Every tunnel.UDPSession the netstack opens (one per local 4-tuple) keeps
// one Rome UDP flow per destination. The first payload to a destination sends ROME_UDP_OPEN (resumable) and the
// payload right behind it: the server keeps up to 8 early datagrams until the flow is open (§7.1), so a DNS query
// costs one round trip. Payloads go as HTTP Datagrams when they fit the path, otherwise as DATAGRAM capsules on the
// session stream (always on carrier T). After a resume the flows are re-opened with flags bit 1, the same flow ID and
// authority (§7.3); after a new session (not resumed) they are forgotten and the next payload opens a new flow.
// While detached, payloads are dropped (§7.3: datagrams lost meanwhile are lost); flows closed meanwhile are closed on
// the server after a resume. Port 53 is not special here: the server's 10 s port-53 idle rule applies.
//
// A destination the server refused is held for a while (udpHold) so a device retrying it does not send an OPEN per
// packet, and a socket keeps at most udpMaxFlowsPerSocket flows, closing the least recently used beyond.

func init() {
	newUDPMux = func(s *Session) udpMux {
		m := newUDPFlows(s.cfg.Now)
		m.await = s.awaitOffered
		return m
	}
}

const (
	// udpQueue is how many received payloads one UDP session holds before it drops (the netstack reads them at once).
	udpQueue = 64
	// udpMaxFlowsPerSocket caps one socket's destinations; beyond it the least recently used flow is closed.
	udpMaxFlowsPerSocket = 256
	// udpMaxHeld caps the refused destinations remembered per session.
	udpMaxHeld = 64
	// udpRefusedHold is how long a destination refused for policy or routing (errors 2, 6, 7) is not re-opened.
	udpRefusedHold = 5 * time.Second
	// udpLimitHold and udpLimitHoldMax bound the hold after connection_limit_reached (error 4), doubling per refusal.
	udpLimitHold    = time.Second
	udpLimitHoldMax = 2 * time.Second
)

// errUDPClosed is returned by a UDP session's methods after Close or the session's end.
var errUDPClosed = errors.New("romeclient: UDP session closed")

// udpFlows is the session's udpMux.
type udpFlows struct {
	now func() time.Time
	// sent is the time of the last payload sent (unix nanoseconds): the session counts as active within a second of
	// it, so a UDP-only session gets pings and the dead-path rule (R3).
	sent atomic.Int64

	mu      sync.Mutex
	att     Attachment // nil while detached
	closed  bool
	byID    map[uint64]*udpFlow
	socks   map[*udpSocket]struct{}
	held    map[string]udpHeld // refused authorities (session-wide)
	pending []uint64           // flows closed while detached: ROME_UDP_CLOSE after a resume

	// exp:udpfec (udpfec.go): the attachment's FECSession, whether payloads go through it, and the attachment whose
	// server offered FEC before it was attached.
	fec         *cuventransport.FECSession
	fecSend     bool
	fecOffer    Attachment
	fecCounters cuventransport.FECCounters
	fecTx       cuventransport.RomeFECSender
	fecRx       cuventransport.RomeFECJoiner
	fecGate     *cuventransport.RomeFECGate
	fecGateOns  atomic.Uint64 // the gates of past attachments, summed at their end
	// drops counts received payloads dropped because the socket's queue (udpQueue) was full.
	drops atomic.Uint64
	// fitDrops counts device QUIC probes exp:fit dropped.
	fitDrops atomic.Uint64
	// await, when set, waits while the session's first attachment is offered but not installed (pipeline.go): the
	// tunnel is open then, and a payload sent now (the device's first DNS query) would be dropped as detached.
	await func()
}

// udpHeld is a refused authority: no OPEN before until; hold is the last hold for error 4 (doubled next time).
type udpHeld struct {
	until time.Time
	hold  time.Duration
}

func newUDPFlows(now func() time.Time) *udpFlows {
	if now == nil {
		now = time.Now
	}
	return &udpFlows{now: now, byID: map[uint64]*udpFlow{}, socks: map[*udpSocket]struct{}{}, held: map[string]udpHeld{}}
}

// udpFlow is one destination of one UDP session.
type udpFlow struct {
	id        uint64
	authority string // the destination as the netstack names it, "ip:port" (IPv6 in brackets)
	sock      *udpSocket
	used      uint64       // the socket's send counter at the last payload (least recently used goes first)
	fit       *pmtufit.Fit // exp:fit (goodput.go); nil when off
}

// udpSocket is one tunnel.UDPSession.
type udpSocket struct {
	m      *udpFlows
	sendMu sync.Mutex // one Send at a time, so a flow's OPEN always precedes its first payload
	flows  map[string]*udpFlow
	sends  uint64
	in     chan udpPayload
	done   chan struct{}
	once   sync.Once
}

type udpPayload struct {
	b    []byte
	from string
}

func (m *udpFlows) open() (tunnel.UDPSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrSessionEnded
	}
	u := &udpSocket{m: m, flows: map[string]*udpFlow{}, in: make(chan udpPayload, udpQueue), done: make(chan struct{})}
	m.socks[u] = struct{}{}
	return u, nil
}

func (m *udpFlows) attach(a Attachment) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.att = a
	m.startFECLocked(a)
	var reopen []*udpFlow
	var closes []uint64
	if a.Resumed() {
		for _, f := range m.byID {
			reopen = append(reopen, f)
		}
		closes = m.pending
	} else {
		// A new session: the server has none of these flows. The next payload to each destination opens a new one.
		for id, f := range m.byID {
			delete(f.sock.flows, f.authority)
			delete(m.byID, id)
		}
	}
	m.pending = nil
	// Queued, not written, under m.mu (review B: run must not wait on a stalled stream; a Send after this goes
	// behind them on the stream).
	var cs []Capsule
	for _, id := range closes {
		cs = append(cs, Capsule{rome.CapsuleUDPClose, quicvarint.Append(nil, id)})
	}
	for _, f := range reopen {
		cs = append(cs, Capsule{rome.CapsuleUDPOpen, udpOpenValue(f.id, rome.UDPResumable|rome.UDPResume, f.authority)})
	}
	a.PostCapsules(cs) // a new attachment's queue is empty; one that died already is re-attached anyway
	m.mu.Unlock()
}

func (m *udpFlows) detach() {
	m.mu.Lock()
	m.att = nil
	m.stopFECLocked()
	m.mu.Unlock()
}

func (m *udpFlows) datagram(flowID uint64, payload []byte) {
	if flowID == rome.FECFlowID {
		m.fecDatagram(payload)
		return
	}
	m.deliver(flowID, payload)
}

// deliver queues one received payload of a flow for its socket.
func (m *udpFlows) deliver(flowID uint64, payload []byte) {
	m.mu.Lock()
	f := m.byID[flowID]
	m.mu.Unlock()
	if f == nil {
		return // unknown flow IDs are dropped (§7.2)
	}
	select {
	case f.sock.in <- udpPayload{b: append([]byte(nil), payload...), from: f.authority}:
	case <-f.sock.done:
	default: // the socket is not reading: drop, as a full UDP receive buffer would
		m.drops.Add(1)
	}
}

func (m *udpFlows) capsule(typ uint64, value []byte) {
	switch typ {
	case rome.CapsuleUDPStatus:
		st, err := rome.ParseUDPStatus(value)
		if err != nil {
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		f := m.byID[st.FlowID]
		if f == nil {
			return
		}
		if st.Status == 200 {
			delete(m.held, f.authority)
			return
		}
		// Refused, or a resumed flow the server no longer has: forget it; the next payload opens a new flow unless
		// the authority is held.
		m.forget(f)
		m.hold(f.authority, st.Error)
	case rome.CapsuleUDPClose:
		id, err := rome.ParseUDPClose(value)
		if err != nil {
			return
		}
		m.mu.Lock()
		if f := m.byID[id]; f != nil {
			m.forget(f)
		}
		m.mu.Unlock()
	}
}

// hold remembers a refused authority (R3): policy and routing refusals for udpRefusedHold, the connection limit for
// a doubling udpLimitHold..udpLimitHoldMax; a terminated resume and DNS errors not at all. m.mu is held.
func (m *udpFlows) hold(authority string, code uint64) {
	now := m.now()
	var h udpHeld
	switch code {
	case rome.UDPErrProhibited, rome.UDPErrUnroutable, rome.UDPErrUnavailable:
		h.until = now.Add(udpRefusedHold)
	case rome.UDPErrLimit:
		h.hold = udpLimitHold
		if prev, ok := m.held[authority]; ok && prev.hold > 0 {
			h.hold = min(2*prev.hold, udpLimitHoldMax)
		}
		h.until = now.Add(h.hold)
	default:
		return
	}
	if _, ok := m.held[authority]; !ok && len(m.held) >= udpMaxHeld {
		var oldest string
		for a, e := range m.held {
			if oldest == "" || e.until.Before(m.held[oldest].until) {
				oldest = a
			}
		}
		delete(m.held, oldest)
	}
	m.held[authority] = h
}

// isHeld reports whether authority may not be opened now. m.mu is held.
func (m *udpFlows) isHeld(authority string) bool {
	h, ok := m.held[authority]
	return ok && m.now().Before(h.until)
}

// forget drops f from both maps; m.mu is held.
func (m *udpFlows) forget(f *udpFlow) {
	delete(m.byID, f.id)
	if f.sock.flows[f.authority] == f {
		delete(f.sock.flows, f.authority)
	}
}

// closeFlows forgets fs and returns the attachment to send their ROME_UDP_CLOSE on, or nil when detached: then they
// wait on the pending list for a resume. m.mu is held.
func (m *udpFlows) closeFlows(fs []*udpFlow) Attachment {
	for _, f := range fs {
		m.forget(f)
		if m.att == nil {
			m.pending = append(m.pending, f.id)
		}
	}
	return m.att
}

func (m *udpFlows) close() {
	m.mu.Lock()
	m.closed = true
	m.att = nil
	m.stopFECLocked()
	socks := make([]*udpSocket, 0, len(m.socks))
	for u := range m.socks {
		socks = append(socks, u)
	}
	m.socks = map[*udpSocket]struct{}{}
	m.byID = map[uint64]*udpFlow{}
	m.pending = nil
	m.mu.Unlock()
	for _, u := range socks {
		u.once.Do(func() { close(u.done) })
	}
}

// udpOpenValue is a ROME_UDP_OPEN capsule's value (spec §7.1).
func udpOpenValue(id, flags uint64, authority string) []byte {
	return append(quicvarint.Append(quicvarint.Append(nil, id), flags), authority...)
}

func sendUDPCloses(a Attachment, fs []*udpFlow) {
	for _, f := range fs {
		_ = a.SendCapsule(rome.CapsuleUDPClose, quicvarint.Append(nil, f.id))
	}
}

// Send sends payload to destination ("ip:port"), opening the destination's flow first if it has none. A payload
// that cannot go (detached, a held destination, the connection failing) is dropped, as UDP would: the netstack
// ignores the error anyway.
func (u *udpSocket) Send(payload []byte, destination string) error {
	ap, err := netip.ParseAddrPort(destination)
	if err != nil {
		return err
	}
	authority := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	u.m.sent.Store(u.m.now().UnixNano())
	if u.m.await != nil {
		u.m.await()
	}
	u.sendMu.Lock()
	defer u.sendMu.Unlock()
	m := u.m
	m.mu.Lock()
	select {
	case <-u.done:
		m.mu.Unlock()
		return errUDPClosed
	default:
	}
	a := m.att
	if a == nil {
		m.mu.Unlock()
		return nil
	}
	u.sends++
	f := u.flows[authority]
	fresh := f == nil
	var evicted []*udpFlow
	if fresh {
		if m.isHeld(authority) {
			m.mu.Unlock()
			return nil
		}
		id := a.NextFlowID()
		if id == 0 || id > rome.MaxFlowID {
			m.mu.Unlock()
			return nil // never a reserved ID (the session ends before it runs out)
		}
		if len(u.flows) >= udpMaxFlowsPerSocket {
			var lru *udpFlow
			for _, g := range u.flows {
				if lru == nil || g.used < lru.used {
					lru = g
				}
			}
			evicted = []*udpFlow{lru}
			m.closeFlows(evicted)
		}
		f = &udpFlow{id: id, authority: authority, sock: u}
		if exp.On(expFit) {
			f.fit = new(pmtufit.Fit)
		}
		u.flows[authority] = f
		m.byID[f.id] = f
	}
	f.used = u.sends
	var fs *cuventransport.FECSession
	if m.fecSend && m.fecGate.On() {
		fs = m.fec
	}
	m.mu.Unlock()
	sendUDPCloses(a, evicted)
	if fresh {
		if err := a.SendCapsule(rome.CapsuleUDPOpen, udpOpenValue(f.id, rome.UDPResumable, authority)); err != nil {
			return nil
		}
	}
	if m.sendFEC(fs, a, f.id, payload) {
		return nil
	}
	if f.fit != nil && a.Kind() == CarrierQ && f.fit.Drop(payload, a.MaxDatagramPayload()-quicvarint.Len(f.id)) {
		m.fitDrops.Add(1)
		return nil // an inner QUIC probe the datagram room would not carry whole (exp:fit)
	}
	sendUDPPayload(a, f.id, payload)
	return nil
}

// sendUDPPayload sends one payload as an HTTP Datagram when it fits the path, otherwise as a DATAGRAM capsule.
func sendUDPPayload(a Attachment, id uint64, payload []byte) {
	b := rome.AppendDatagramPayload(nil, id, payload)
	if a.Kind() == CarrierQ && len(b) <= a.MaxDatagramPayload() {
		if err := a.SendDatagram(b); err == nil {
			return
		}
		// The path's datagram size shrank under us, or the carrier has none: the capsule carries it.
	}
	_ = a.SendCapsule(rome.CapsuleDatagram, b)
}

// Receive returns the next payload and the destination ("ip:port") it came from.
func (u *udpSocket) Receive(ctx context.Context) ([]byte, string, error) {
	select {
	case p := <-u.in:
		return p.b, p.from, nil
	case <-u.done:
		return nil, "", errUDPClosed
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

// Close ends the socket's flows: at once on the server while attached, after a resume while detached.
func (u *udpSocket) Close() error {
	m := u.m
	m.mu.Lock()
	first := false
	u.once.Do(func() { close(u.done); first = true })
	if !first {
		m.mu.Unlock()
		return nil
	}
	delete(m.socks, u)
	fs := make([]*udpFlow, 0, len(u.flows))
	for _, f := range u.flows {
		fs = append(fs, f)
	}
	var a Attachment
	if !m.closed {
		a = m.closeFlows(fs)
	}
	m.mu.Unlock()
	if a != nil {
		sendUDPCloses(a, fs)
	}
	return nil
}

func (m *udpFlows) counters() UDPStats {
	c := &m.fecCounters
	return UDPStats{QueueDrops: m.drops.Load(), FECRepairs: c.RepairsSent.Load(), FECRetransmits: c.Retransmits.Load(),
		FECRecovered: c.Recovered.Load(), FECSplit: m.fecTx.Split.Load(), FECGateOns: m.fecGateOns.Load(),
		FitDrops: m.fitDrops.Load()}
}

// lastSend is the time of the last UDP payload sent (Session.active).
func (m *udpFlows) lastSend() time.Time { return time.Unix(0, m.sent.Load()) }
