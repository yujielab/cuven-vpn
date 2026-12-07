package romeclient

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// D1: UDP flows (spec §7, ROME-CLIENT §3). Every tunnel.UDPSession the netstack opens (one per local 4-tuple) keeps
// one Rome UDP flow per destination. The first payload to a destination sends ROME_UDP_OPEN (resumable) and the
// payload right behind it: the server keeps up to 8 early datagrams until the flow is open (§7.1), so a DNS query
// costs one round trip. Payloads go as HTTP Datagrams when they fit the path, otherwise as DATAGRAM capsules on the
// session stream (always on carrier T). After a resume the flows are re-opened with flags bit 1, the same flow ID and
// authority (§7.3); after a new session (not resumed) they are forgotten and the next payload opens a new flow.
// While detached, payloads are dropped (§7.3: datagrams lost meanwhile are lost). Port 53 is not special here: the
// server's 10 s port-53 idle rule applies.

func init() {
	newUDPMux = func(s *Session) udpMux { return newUDPFlows() }
}

// udpQueue is how many received payloads one UDP session holds before it drops (the netstack reads them at once).
const udpQueue = 64

// errUDPClosed is returned by a UDP session's methods after Close or the session's end.
var errUDPClosed = errors.New("romeclient: UDP session closed")

// udpFlows is the session's udpMux.
type udpFlows struct {
	mu     sync.Mutex
	att    Attachment // nil while detached
	closed bool
	byID   map[uint64]*udpFlow
	socks  map[*udpSocket]struct{}
}

func newUDPFlows() *udpFlows {
	return &udpFlows{byID: map[uint64]*udpFlow{}, socks: map[*udpSocket]struct{}{}}
}

// udpFlow is one destination of one UDP session.
type udpFlow struct {
	id        uint64
	authority string // the destination as the netstack names it, "ip:port" (IPv6 in brackets)
	sock      *udpSocket
}

// udpSocket is one tunnel.UDPSession.
type udpSocket struct {
	m      *udpFlows
	sendMu sync.Mutex // one Send at a time, so a flow's OPEN always precedes its first payload
	flows  map[string]*udpFlow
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

// attachmentResumed reports whether a continues the session the flows were opened on. The session's own attachment
// knows; any other Attachment (tests) counts as resumed.
func attachmentResumed(a Attachment) bool {
	if at, ok := a.(*attachment); ok {
		return at.resumed
	}
	if r, ok := a.(interface{ Resumed() bool }); ok {
		return r.Resumed()
	}
	return true
}

func (m *udpFlows) attach(a Attachment) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.att = a
	var reopen []*udpFlow
	if attachmentResumed(a) {
		for _, f := range m.byID {
			reopen = append(reopen, f)
		}
	} else {
		// A new session: the server has none of these flows. The next payload to each destination opens a new one.
		for id, f := range m.byID {
			delete(f.sock.flows, f.authority)
			delete(m.byID, id)
		}
	}
	m.mu.Unlock()
	for _, f := range reopen {
		_ = a.SendCapsule(rome.CapsuleUDPOpen, udpOpenValue(f.id, rome.UDPResumable|rome.UDPResume, f.authority))
	}
}

func (m *udpFlows) detach() {
	m.mu.Lock()
	m.att = nil
	m.mu.Unlock()
}

func (m *udpFlows) datagram(flowID uint64, payload []byte) {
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
	}
}

func (m *udpFlows) capsule(typ uint64, value []byte) {
	var id uint64
	switch typ {
	case rome.CapsuleUDPStatus:
		st, err := rome.ParseUDPStatus(value)
		if err != nil || st.Status == 200 {
			return
		}
		id = st.FlowID // refused, or a resumed flow the server no longer has: the next payload opens a new flow
	case rome.CapsuleUDPClose:
		var err error
		if id, err = rome.ParseUDPClose(value); err != nil {
			return
		}
	default:
		return
	}
	m.mu.Lock()
	if f := m.byID[id]; f != nil {
		m.forget(f)
	}
	m.mu.Unlock()
}

// forget drops f from both maps; m.mu is held.
func (m *udpFlows) forget(f *udpFlow) {
	delete(m.byID, f.id)
	if f.sock.flows[f.authority] == f {
		delete(f.sock.flows, f.authority)
	}
}

func (m *udpFlows) close() {
	m.mu.Lock()
	m.closed = true
	m.att = nil
	socks := make([]*udpSocket, 0, len(m.socks))
	for u := range m.socks {
		socks = append(socks, u)
	}
	m.socks = map[*udpSocket]struct{}{}
	m.byID = map[uint64]*udpFlow{}
	m.mu.Unlock()
	for _, u := range socks {
		u.once.Do(func() { close(u.done) })
	}
}

// udpOpenValue is a ROME_UDP_OPEN capsule's value (spec §7.1).
func udpOpenValue(id, flags uint64, authority string) []byte {
	return append(quicvarint.Append(quicvarint.Append(nil, id), flags), authority...)
}

// Send sends payload to destination ("ip:port"), opening the destination's flow first if it has none. A payload
// that cannot go (detached, the connection failing) is dropped, as UDP would: the netstack ignores the error anyway.
func (u *udpSocket) Send(payload []byte, destination string) error {
	ap, err := netip.ParseAddrPort(destination)
	if err != nil {
		return err
	}
	authority := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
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
	f := u.flows[authority]
	fresh := f == nil
	if fresh {
		f = &udpFlow{id: a.NextFlowID(), authority: authority, sock: u}
		u.flows[authority] = f
		m.byID[f.id] = f
	}
	m.mu.Unlock()
	if fresh {
		if err := a.SendCapsule(rome.CapsuleUDPOpen, udpOpenValue(f.id, rome.UDPResumable, authority)); err != nil {
			return nil
		}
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

// Close ends the session's flows, telling the server while attached.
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
	a := m.att
	ids := make([]uint64, 0, len(u.flows))
	for _, f := range u.flows {
		ids = append(ids, f.id)
		m.forget(f)
	}
	m.mu.Unlock()
	if a != nil {
		for _, id := range ids {
			_ = a.SendCapsule(rome.CapsuleUDPClose, quicvarint.Append(nil, id))
		}
	}
	return nil
}
