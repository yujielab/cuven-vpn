package shield

import "encoding/binary"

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
	slot, i := s.slots.get()
	if slot == nil {
		return Forward
	}
	defer s.slots.put(i, MaxName)
	var m dnsMessage
	n, ok := readQuestion(msg, &m, slot)
	if !ok || !m.response() || m.rcode() != 0 || m.an == 0 || m.compressedQname || m.flags&0x0200 != 0 { // TC: pass
		return Forward
	}
	if n = normalize(slot[:n]); n == 0 {
		return Forward
	}
	set := s.set.Load()
	if q := set.lookup(slot[:n]); q.never || q.listed {
		return Forward // the question itself is the gate's and the in-place layer's
	}
	off, links := m.questionEnd, 0
	var hit match
	found := false
	for range m.an {
		next, _, ok := readName(msg, off, slot)
		if !ok || next+10 > len(msg) {
			return Forward
		}
		rtype := binary.BigEndian.Uint16(msg[next:])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		rdata := next + 10
		if rdata+rdlen > len(msg) {
			return Forward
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
			return Forward
		}
		_, tn, ok := readName(msg[:rdata+rdlen], target, slot)
		if !ok {
			return Forward
		}
		if tn = normalize(slot[:tn]); tn == 0 {
			continue
		}
		t := set.lookup(slot[:tn])
		if t.never {
			return Forward
		}
		if (t.listed || t.cloak) && !found {
			hit, found = t, true
		}
	}
	if !found {
		return Forward
	}
	decision, service, category := s.decideMatch(hit, true)
	s.report.checked(GateCNAME)
	if decision == Allowed {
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
