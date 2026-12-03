package shield

import (
	"encoding/binary"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// outDNS is the in-place DNS layer (DESIGN13 C4, v1 mechanism A; 标准 only): a port-53 query for a listed name is
// answered NODATA as the server it was sent to, and dropped. Anything the reader cannot read passes (I2).
func (s *Shield) outDNS(p *pkt) (v Verdict) {
	defer s.guard()
	msg := p.payload()
	slot, i := s.slots.get()
	if slot == nil {
		s.report.unchecked(GateDNS)
		return Forward
	}
	defer s.slots.put(i, MaxName)
	var m dnsMessage
	n, ok := readQuestion(msg, &m, slot)
	if !ok || m.response() {
		return Forward
	}
	n = normalize(slot[:n])
	if n == 0 {
		return Forward
	}
	decision, service, category := s.Decide(slot[:n])
	s.report.checked(GateDNS)
	switch decision {
	case Observed:
		s.report.observed(GateDNS)
		return Forward
	case Allowed:
		s.report.allowed(GateDNS)
		return Forward
	case Blocked:
	default:
		return Forward
	}
	if m.compressedQname { // cannot echo the question byte for byte: pass rather than answer differently
		s.report.unchecked(GateDNS)
		return Forward
	}
	answer := nodata(m.id, m.flags&0x0100 != 0, msg[dnsHeaderLength:m.questionEnd], hasOPT(msg, &m))
	s.toDevice(udpToDevice(p, answer))
	clear(answer)
	s.report.blocked(GateDNS, service, category, s.now())
	return Drop
}

// inDNS is C5 on answers still passing through the tunnel: a NOERROR answer whose question is not itself blocked, but
// whose CNAME chain or HTTPS/SVCB AliasMode target reaches a listed or cloaking zone, is dropped and the device gets
// NODATA instead. Truncated, looping or oversized answers pass.
func (s *Shield) inDNS(p *pkt) (v Verdict) {
	defer s.guard()
	msg := p.payload()
	var m dnsMessage
	decision, service, category, ok := s.walkAnswer(msg, &m)
	if !ok {
		return Forward
	}
	s.report.checked(GateCNAME)
	switch decision {
	case Observed:
		s.report.observed(GateCNAME)
		return Forward
	case Allowed:
		s.report.allowed(GateCNAME)
		return Forward
	}
	if decision != Blocked {
		return Forward
	}
	answer := nodata(m.id, m.flags&0x0100 != 0, msg[dnsHeaderLength:m.questionEnd], hasOPT(msg, &m))
	s.toDevice(udpAlong(p, answer))
	clear(answer)
	s.report.blocked(GateCNAME, service, category, s.now())
	return Drop
}

// walkAnswer is the alias walk over a full DNS response (C5): ok is true when the answer's chain reaches a listed or
// cloaking zone and was decided (Blocked or Allowed); false when it passes untouched (no such link, a never-block
// question or link, a truncated, oversized, looping or unreadable answer). Names go through one slot.
func (s *Shield) walkAnswer(msg []byte, m *dnsMessage) (Decision, uint16, trackerdata.Category, bool) {
	slot, i := s.slots.get()
	if slot == nil {
		return Passed, 0, 0, false
	}
	defer s.slots.put(i, MaxName)
	n, ok := readQuestion(msg, m, slot)
	if !ok || !m.response() || m.rcode() != 0 || m.an == 0 || m.compressedQname || m.flags&0x0200 != 0 { // TC: pass
		return Passed, 0, 0, false
	}
	if n = normalize(slot[:n]); n == 0 {
		return Passed, 0, 0, false
	}
	set := s.set.Load()
	q := set.lookup(slot[:n])
	if q.never || q.listed && q.verified {
		return Passed, 0, 0, false // the question itself is the gate's and the in-place layer's
	}
	off, links := m.questionEnd, 0
	best, bestService, bestCategory, found := Passed, uint16(0), trackerdata.Category(0), false
	for range m.an {
		next, _, ok := readName(msg, off, slot)
		if !ok || next+10 > len(msg) {
			return Passed, 0, 0, false
		}
		rtype := binary.BigEndian.Uint16(msg[next:])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		rdata := next + 10
		if rdata+rdlen > len(msg) {
			return Passed, 0, 0, false
		}
		target := -1
		switch rtype {
		case dnsTypeCNAME:
			target = rdata
		case dnsTypeHTTPS, dnsTypeSVCB:
			if rdlen >= 3 && binary.BigEndian.Uint16(msg[rdata:]) == 0 { // AliasMode
				target = rdata + 2
			}
		}
		off = rdata + rdlen
		if target < 0 {
			continue
		}
		if links++; links > maxAliasLinks {
			return Passed, 0, 0, false
		}
		_, tn, ok := readName(msg[:rdata+rdlen], target, slot)
		if !ok {
			return Passed, 0, 0, false
		}
		if tn = normalize(slot[:tn]); tn == 0 {
			continue
		}
		t := set.lookup(slot[:tn])
		if t.never {
			return Passed, 0, 0, false
		}
		// Every link is decided and the strongest decision wins (Blocked over Allowed over Observed; the first of
		// equals): a counted link, or one a 放行 or pause lets through, never hides a blocking link behind or before it.
		if !t.listed && !t.cloak {
			continue
		}
		if d, service, category := s.decideMatch(t, true); !found || strength(d) > strength(best) {
			best, bestService, bestCategory, found = d, service, category, true
		}
	}
	// A counted-only question is the gate's and the in-place layer's unless a link blocks.
	if !found || q.listed && best != Blocked {
		return Passed, 0, 0, false
	}
	return best, bestService, bestCategory, true
}

// strength orders an alias walk's link decisions: the chain is as strong as its strongest link.
func strength(d Decision) int {
	switch d {
	case Blocked:
		return 3
	case Allowed:
		return 2
	case Observed:
		return 1
	}
	return 0
}

// Verdict implements NameFilter for the resolver: the one decision on a query name (normalized or not; it is
// normalized in a slot). The resolver answers a blocked name itself and counts it through the shield's report.
func (s *Shield) Verdict(name []byte) (block bool, service uint16) {
	if !s.active() || len(name) > MaxName {
		return false, 0
	}
	defer s.guard()
	slot, i := s.slots.get()
	if slot == nil {
		return false, 0
	}
	defer s.slots.put(i, MaxName)
	n := normalize(slot[:copy(slot[:], name)])
	if n == 0 {
		return false, 0
	}
	decision, service, category := s.Decide(slot[:n])
	s.report.checked(GateDNS)
	switch decision {
	case Observed:
		s.report.observed(GateDNS)
	case Allowed:
		s.report.allowed(GateDNS)
	case Blocked:
		s.report.blocked(GateDNS, service, category, s.now())
		return true, service
	}
	return false, 0
}

// AnswerVerdict implements NameFilter: the CNAME and HTTPS-alias walk over a full upstream response (C5).
func (s *Shield) AnswerVerdict(msg []byte) (block bool, service uint16) {
	if !s.active() {
		return false, 0
	}
	defer s.guard()
	var m dnsMessage
	decision, service, category, ok := s.walkAnswer(msg, &m)
	if !ok {
		return false, 0
	}
	s.report.checked(GateCNAME)
	switch decision {
	case Observed:
		s.report.observed(GateCNAME)
	case Allowed:
		s.report.allowed(GateCNAME)
	case Blocked:
		s.report.blocked(GateCNAME, service, category, s.now())
		return true, service
	}
	return false, 0
}

var _ NameFilter = (*Shield)(nil)
