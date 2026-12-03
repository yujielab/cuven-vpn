package shield

import (
	"hash/maphash"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
	"github.com/yujielab/cuven-vpn/core/internal/tlshello"
)

// QUIC gate bounds (DESIGN13 C3, D13-QUICINIT): 16 assemblies for hellos still being received, 2 s each; decided
// flows are remembered for 10 s so a connection's later Initials (ACKs, retransmissions) are not opened again.
const (
	quicAssemblies   = 16
	quicMillis       = 2000
	quicDecided      = 256
	quicDecidedMilli = 10_000
	// minInitialDatagram: a client's Initial datagrams are at least 1200 bytes (RFC 9000 §14.1); a server discards
	// smaller ones, so they never carry a hello the server reads.
	minInitialDatagram = 1200
)

type quicSlot struct {
	used bool
	flow uint64
	at   uint32
	a    quicinitial.Assembly
}

type quicDecision struct {
	flow    uint64
	at      uint32
	blocked bool // a blocked connection: its datagrams are dropped, the window sliding while it retries
}

type quicGate struct {
	active  atomic.Int32
	opener  *quicinitial.Opener
	slots   [quicAssemblies]quicSlot
	decided [quicDecided]quicDecision
}

func (g *quicGate) init() { g.opener = quicinitial.NewOpener() }

func (g *quicGate) clear() {
	for i := range g.slots {
		g.slots[i].a.Reset()
		g.slots[i].used = false
	}
	g.active.Store(0)
	g.decided = [quicDecided]quicDecision{}
}

// lookup reports whether the connection was decided in the last 10 s and whether it was blocked; a blocked one's
// window restarts.
func (g *quicGate) lookup(flow uint64, now uint32) (decided, blocked bool) {
	for i := range g.decided {
		d := &g.decided[i]
		if d.flow != flow || d.at == 0 || now-d.at >= quicDecidedMilli {
			continue
		}
		if d.blocked {
			d.at = max(now, 1)
		}
		return true, d.blocked
	}
	return false, false
}

// decide records a decision. It takes an empty or aged entry, else the oldest passed one; a live blocked entry is
// overwritten only when every entry is one (never while a passed entry can go), so load cannot let a blocked
// connection's retransmission through.
func (g *quicGate) decide(flow uint64, now uint32, blocked bool) {
	slot, oldestPassed, oldest := -1, -1, 0
	for i := range g.decided {
		d := &g.decided[i]
		if d.at == 0 || now-d.at >= quicDecidedMilli {
			slot = i
			break
		}
		if !d.blocked && (oldestPassed < 0 || d.at < g.decided[oldestPassed].at) {
			oldestPassed = i
		}
		if d.at < g.decided[oldest].at {
			oldest = i
		}
	}
	if slot < 0 {
		slot = oldestPassed
	}
	if slot < 0 {
		slot = oldest
	}
	g.decided[slot] = quicDecision{flow: flow, at: max(now, 1), blocked: blocked}
}

func (g *quicGate) release(slot *quicSlot) {
	slot.a.Reset()
	slot.used = false
	g.active.Add(-1)
}

// outUDP judges a device datagram: port-53 DNS in place, and QUIC Initials.
func (s *Shield) outUDP(p *pkt) Verdict {
	if p.dport == 53 && s.config.DNSInPlace {
		return s.outDNS(p)
	}
	if p.dport == 853 && s.steer.Load() != nil && s.steerDatagram(p) { // DNS over QUIC: C8 refuses the port while armed
		return Drop
	}
	payload := p.payload()
	if len(payload) < minInitialDatagram || payload[0]&0x80 == 0 {
		return Forward
	}
	return s.outQUIC(p)
}

func (s *Shield) outQUIC(p *pkt) (v Verdict) {
	defer s.guard()
	_, dcid, ok := quicinitial.DCID(p.payload())
	if !ok {
		return Forward
	}
	socket := s.flowHash(p)
	// A connection is its 4-tuple and its Initial's Destination Connection ID: each connection on a socket pair (a
	// shared QUIC transport, the connection a Retry starts) has its own assembly and is judged on its own.
	flow := socket ^ maphash.Bytes(s.seed, dcid)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return Forward
	}
	now := s.now()
	// A blocked connection's retransmissions are dropped, its window sliding while it retries; another connection on
	// the same socket pair is judged on its own.
	if decided, blocked := s.quic.lookup(flow, now); decided {
		if blocked {
			return Drop
		}
		return Forward
	}
	var slot *quicSlot
	for i := range s.quic.slots {
		if sl := &s.quic.slots[i]; sl.used && sl.flow == flow {
			slot = sl
			break
		}
	}
	if slot == nil {
		for i := range s.quic.slots {
			sl := &s.quic.slots[i]
			if sl.used && now-sl.at > quicMillis {
				s.quic.release(sl)
				s.report.unchecked(GateQUIC)
			}
			if !sl.used && slot == nil {
				slot = sl
			}
		}
		if slot == nil {
			s.report.unchecked(GateQUIC)
			return Forward
		}
		slot.used, slot.flow, slot.at = true, flow, now
		s.quic.active.Add(1)
		if st := s.steerer(); st != nil {
			st.FlowStarted() // a new QUIC connection
		}
	}
	switch s.quic.opener.Open(p.payload(), &slot.a) {
	case quicinitial.NotInitial, quicinitial.OtherConnection:
		if slot.a.Datagrams() == 0 {
			s.quic.release(slot)
		}
		return Forward
	case quicinitial.More:
		if slot.a.Datagrams() == 0 {
			// Authenticated Initials without CRYPTO data (a client's ACKs under the server's connection ID): no
			// hello to judge.
			s.quic.release(slot)
		}
		return Forward
	case quicinitial.Invalid:
		s.quic.release(slot)
		s.quic.decide(flow, now, false)
		s.report.unchecked(GateQUIC)
		return Forward
	}
	name, i := s.slots.get()
	if name == nil {
		s.quic.release(slot)
		s.report.unchecked(GateQUIC)
		return Forward
	}
	defer s.slots.put(i, MaxName)
	r, info := tlshello.ParseHandshakeInto(slot.a.Hello(), name)
	s.quic.release(slot)
	if r != tlshello.Done {
		s.quic.decide(flow, now, false)
		s.report.unchecked(GateQUIC)
		return Forward
	}
	v = s.verdict(GateQUIC, p, name, info.NameLen, info.ECH, info.Size)
	s.quic.decide(flow, now, v == Drop)
	return v
}
