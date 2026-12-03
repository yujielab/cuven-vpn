package resolver

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Shadow is RS1 (DESIGN13 §3.4 oracle (d), 实验性, count only): in 标准, while the system's DNS still goes in plain
// through the tunnel to the profile's server, each query is also asked over the core's DoH at the same provider and
// the two answers are compared by RCODE and by whether the asked type is present, never by addresses. The figures
// (agreement, warm and cold extra latency) decide whether RS2 may serve. The shadow never changes, delays or answers
// a packet; it reads copies.

const (
	shadowSlots    = 64
	shadowInFlight = 16
	shadowMaxAge   = 5 * time.Second
)

// Warmer is implemented by an upstream that can tell whether its connection is open (core/doh's Client): a query
// asked then is "warm".
type Warmer interface {
	Warm() bool
}

type shadowKey struct {
	client netip.AddrPort
	server netip.Addr
	id     uint16
}

type shadowSlot struct {
	used      bool
	key       shadowKey
	qtype     uint16
	start     time.Time
	warm      bool
	sysDone   bool
	sysRCode  uint8
	sysHas    bool
	sysAt     time.Duration
	dohDone   bool
	dohFailed bool
	dohRCode  uint8
	dohHas    bool
	dohAt     time.Duration
}

// Shadow compares the system's plain answers with core DoH answers. Its methods are safe for concurrent use.
type Shadow struct {
	up      Upstream
	servers []netip.Addr
	ctx     context.Context
	cancel  context.CancelFunc
	sem     chan struct{}
	wg      sync.WaitGroup

	mu     sync.Mutex
	slots  [shadowSlots]shadowSlot
	next   int
	closed bool

	compared, agreed, rcodeDiffer, typeDiffer, systemUnanswered, dohFailed, skipped atomic.Uint64
	warmDelta, coldDelta                                                            histogram
	coldCount                                                                       atomic.Uint64
}

// NewShadow returns a shadow asking up about the queries sent to servers, the profile's own plain DNS servers. A
// query an app sends to any other server is never shadowed: its name must not reach the profile's provider.
func NewShadow(up Upstream, servers ...netip.Addr) *Shadow {
	s := &Shadow{up: up, sem: make(chan struct{}, shadowInFlight)}
	for _, a := range servers {
		if a.IsValid() {
			s.servers = append(s.servers, a.Unmap())
		}
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s
}

// udpDNS reads a UDP packet's addresses and DNS payload when one of its ports is 53 (toServer: the destination).
func udpDNS(packet []byte, toServer bool) (src, dst netip.AddrPort, payload []byte, ok bool) {
	// The cheap test first: UDP, and port 53 where it must be.
	var transport []byte
	var proto byte
	switch {
	case len(packet) >= 28 && packet[0]>>4 == 4:
		ihl := int(packet[0]&0x0f) * 4
		if ihl < 20 || len(packet) < ihl+8 {
			return
		}
		proto, transport = packet[9], packet[ihl:]
	case len(packet) >= 48 && packet[0]>>4 == 6:
		proto, transport = packet[6], packet[40:]
	default:
		return
	}
	if proto != protoUDP {
		return
	}
	port := binary.BigEndian.Uint16(transport[2:])
	if !toServer {
		port = binary.BigEndian.Uint16(transport)
	}
	if port != 53 {
		return
	}
	var p ipPacket
	if !parseIP(packet, &p) {
		return
	}
	return netip.AddrPortFrom(p.src, p.srcPort), netip.AddrPortFrom(p.dst, p.dstPort), p.payload, true
}

// Outbound observes a device packet on its way into the tunnel: a plain DNS query starts a shadow query.
func (s *Shadow) Outbound(packet []byte) {
	src, dst, msg, ok := udpDNS(packet, true)
	if !ok {
		return
	}
	if !slices.Contains(s.servers, dst.Addr()) {
		s.skipped.Add(1)
		return
	}
	var m message
	if parse(msg, &m) != nil || m.h.response || m.h.opcode != 0 {
		return
	}
	m.q.name.wipe()
	key := shadowKey{client: src, server: dst.Addr(), id: m.h.id}
	select {
	case s.sem <- struct{}{}:
	default:
		s.skipped.Add(1)
		return
	}
	now := time.Now()
	warm := false
	if w, ok := s.up.(Warmer); ok {
		warm = w.Warm()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.sem
		return
	}
	index := s.claim(key, now)
	s.slots[index] = shadowSlot{used: true, key: key, qtype: m.q.qtype, start: now, warm: warm}
	s.wg.Add(1)
	s.mu.Unlock()
	query := prepareQuery(make([]byte, 0, 640), msg, &m)
	go func() {
		defer s.wg.Done()
		defer func() { <-s.sem }()
		defer clear(query)
		ctx, cancel := context.WithTimeout(s.ctx, shadowMaxAge)
		defer cancel()
		answer, err := s.up.Exchange(ctx, query, make([]byte, 0, 1536))
		defer clear(answer)
		var am message
		if err == nil {
			err = parse(answer, &am)
			am.q.name.wipe()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		slot := &s.slots[index]
		if !slot.used || slot.key != key || slot.start != now {
			return // replaced meanwhile
		}
		slot.dohDone, slot.dohAt = true, time.Since(now)
		if err != nil {
			slot.dohFailed = true
		} else {
			slot.dohRCode, slot.dohHas = am.h.rcode, am.answerTypes&typeBit(slot.qtype) != 0
		}
		s.settle(slot)
	}()
}

// claim returns the slot for a new query: a free one, else the oldest, which is counted as unanswered by the system
// if it was still waiting.
func (s *Shadow) claim(key shadowKey, now time.Time) int {
	for i := range s.slots {
		if !s.slots[i].used {
			return i
		}
	}
	index := s.next
	s.next = (s.next + 1) % shadowSlots
	if old := &s.slots[index]; old.used && !old.sysDone {
		s.systemUnanswered.Add(1)
	}
	return index
}

// Inbound observes a packet from the tunnel on its way to the device: a plain DNS answer completes its shadow.
func (s *Shadow) Inbound(packet []byte) {
	src, dst, msg, ok := udpDNS(packet, false)
	if !ok || len(msg) < dnsHeaderLen {
		return
	}
	var m message
	if parse(msg, &m) != nil || !m.h.response {
		return
	}
	m.q.name.wipe()
	key := shadowKey{client: dst, server: src.Addr(), id: m.h.id}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.slots {
		slot := &s.slots[i]
		if slot.used && !slot.sysDone && slot.key == key && slot.qtype == m.q.qtype {
			slot.sysDone, slot.sysAt = true, time.Since(slot.start)
			slot.sysRCode, slot.sysHas = m.h.rcode, m.answerTypes&typeBit(slot.qtype) != 0
			s.settle(slot)
			return
		}
	}
}

// settle compares a slot once both answers are in, and frees it. The caller holds mu.
func (s *Shadow) settle(slot *shadowSlot) {
	if !slot.sysDone || !slot.dohDone {
		return
	}
	if slot.dohFailed {
		s.dohFailed.Add(1)
	} else {
		s.compared.Add(1)
		switch {
		case slot.sysRCode != slot.dohRCode:
			s.rcodeDiffer.Add(1)
		case slot.sysHas != slot.dohHas:
			s.typeDiffer.Add(1)
		default:
			s.agreed.Add(1)
		}
		delta := max(slot.dohAt-slot.sysAt, 0)
		if slot.warm {
			s.warmDelta.observe(delta)
		} else {
			s.coldDelta.observe(delta)
			s.coldCount.Add(1)
		}
	}
	*slot = shadowSlot{}
}

// ShadowStats are RS1's figures for the session.
type ShadowStats struct {
	// Compared counts queries answered by both; Agreed those with the same RCODE and the same presence of the asked
	// type. RCodeDiffer and TypeDiffer split the disagreements.
	Compared, Agreed, RCodeDiffer, TypeDiffer uint64
	// SystemUnanswered counts shadows whose system answer never came; DoHFailed those whose DoH query failed;
	// Skipped queries not shadowed because shadowInFlight were busy.
	SystemUnanswered, DoHFailed, Skipped uint64
	// WarmP50Ms and WarmP95Ms are DoH's extra time over the system's answer with the connection open; ColdP50Ms is
	// the same for a cold connection, ColdCount how many. -1 when there is none.
	WarmP50Ms, WarmP95Ms, ColdP50Ms int64
	ColdCount                       uint64
}

// Stats returns the shadow's figures.
func (s *Shadow) Stats() ShadowStats {
	return ShadowStats{
		Compared: s.compared.Load(), Agreed: s.agreed.Load(), RCodeDiffer: s.rcodeDiffer.Load(), TypeDiffer: s.typeDiffer.Load(),
		SystemUnanswered: s.systemUnanswered.Load(), DoHFailed: s.dohFailed.Load(), Skipped: s.skipped.Load(),
		WarmP50Ms: s.warmDelta.quantile(0.5), WarmP95Ms: s.warmDelta.quantile(0.95), ColdP50Ms: s.coldDelta.quantile(0.5),
		ColdCount: s.coldCount.Load(),
	}
}

// Close stops the shadow's queries.
func (s *Shadow) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
	s.mu.Lock()
	clear(s.slots[:])
	s.mu.Unlock()
}
