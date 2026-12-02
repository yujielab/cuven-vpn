package shield

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/internal/tlshello"
)

// TLS gate bounds (DESIGN13 C3): a hello longer than one segment is placed by sequence offset, out of order, in one
// of 16 stashes of 6 KiB, for at most 4 segments and 2 s. No packet is held: segments pass while the hello is
// incomplete, and the segment that completes it is the one judged.
const (
	tcpStashes       = 16
	stashSize        = 6 << 10
	stashMillis      = 2000
	maxStashSegments = 4
	maxStashRanges   = 8
	maxHTTPHead      = 2 << 10
)

type stash struct {
	used     bool
	flow     uint64
	base     uint32
	at       uint32
	segments int
	high     int
	nranges  int
	ranges   [maxStashRanges][2]int
	buf      [stashSize]byte
}

func (st *stash) free() {
	clear(st.buf[:st.high])
	*st = stash{buf: st.buf}
}

// place copies data at offset into the stash's gaps (the first copy wins, as in the server's TCP).
func (st *stash) place(offset int, data []byte) bool {
	start, end := offset, offset+len(data)
	if start < 0 || end > stashSize {
		return false
	}
	pos := start
	fill := func(from, to int) {
		if from < to {
			copy(st.buf[from:to], data[from-start:to-start])
			st.high = max(st.high, to)
		}
	}
	for _, r := range st.ranges[:st.nranges] {
		if r[1] <= pos || r[0] >= end {
			continue
		}
		fill(pos, min(r[0], end))
		pos = max(pos, r[1])
	}
	fill(pos, end)
	merged, out := [2]int{start, end}, 0
	var keep [maxStashRanges + 1][2]int
	placed := false
	for _, r := range st.ranges[:st.nranges] {
		switch {
		case r[1] < merged[0]:
			keep[out] = r
			out++
		case merged[1] < r[0]:
			if !placed {
				keep[out], placed = merged, true
				out++
			}
			keep[out] = r
			out++
		default:
			merged = [2]int{min(merged[0], r[0]), max(merged[1], r[1])}
		}
	}
	if !placed {
		keep[out] = merged
		out++
	}
	if out > maxStashRanges {
		return false
	}
	copy(st.ranges[:], keep[:out])
	st.nranges = out
	return true
}

func (st *stash) prefix() int {
	if st.nranges == 0 || st.ranges[0][0] != 0 {
		return 0
	}
	return st.ranges[0][1]
}

type tcpGate struct {
	active  atomic.Int32 // stashes in use: the per-packet check reads only this
	stashes [tcpStashes]stash
	scratch [stashSize]byte
}

func (g *tcpGate) init() {}

func (g *tcpGate) clear() {
	for i := range g.stashes {
		if g.stashes[i].used {
			g.stashes[i].free()
		}
	}
	g.active.Store(0)
	clear(g.scratch[:])
}

func (g *tcpGate) find(flow uint64) *stash {
	for i := range g.stashes {
		if st := &g.stashes[i]; st.used && st.flow == flow {
			return st
		}
	}
	return nil
}

func (g *tcpGate) release(st *stash) {
	st.free()
	g.active.Add(-1)
}

// flowRing remembers blocked flows for 10 s, so the device's retransmissions of a blocked flow never pass.
type flowRing struct {
	n       atomic.Int32
	entries [blockedFlows]struct {
		flow uint64
		at   uint32
	}
	next int
}

func (r *flowRing) add(flow uint64, now uint32) {
	r.entries[r.next].flow, r.entries[r.next].at = flow, now
	r.next = (r.next + 1) % blockedFlows
	if r.n.Load() < blockedFlows {
		r.n.Add(1)
	}
}

func (r *flowRing) has(flow uint64, now uint32) bool {
	for i := range r.entries[:r.n.Load()] {
		if e := &r.entries[i]; e.flow == flow && now-e.at < blockedMillis {
			return true
		}
	}
	return false
}

func (r *flowRing) clear() {
	r.entries = [blockedFlows]struct {
		flow uint64
		at   uint32
	}{}
	r.next = 0
	r.n.Store(0)
}

// looksLikeHello reports whether a TCP payload starts a TLS handshake record holding a ClientHello.
func looksLikeHello(b []byte) bool {
	return len(b) >= 1 && b[0] == 0x16 && (len(b) < 2 || b[1] == 3) && (len(b) < 6 || b[5] == 1)
}

func (s *Shield) outTCP(p *pkt) Verdict {
	payload := p.payload()
	if s.blocked.n.Load() > 0 {
		flow := s.flowHash(p)
		s.mu.Lock()
		hit := s.blocked.has(flow, s.now())
		s.mu.Unlock()
		if hit {
			if p.flags&tcpRST != 0 {
				return Forward
			}
			return Drop
		}
	}
	stashed := s.tcp.active.Load() > 0
	if len(payload) == 0 {
		if stashed && p.flags&(tcpRST|tcpFIN) != 0 {
			flow := s.flowHash(p)
			s.mu.Lock()
			if st := s.tcp.find(flow); st != nil {
				s.tcp.release(st)
			}
			s.mu.Unlock()
		}
		return Forward
	}
	if stashed {
		if v, ok := s.continueStash(p); ok {
			return v
		}
	}
	switch {
	case looksLikeHello(payload):
		return s.tlsFirst(p)
	case isHTTPRequest(payload):
		return s.httpFirst(p)
	}
	return Forward
}

// tlsFirst judges a segment that starts a ClientHello: in place when it holds all of it, else it opens a stash.
func (s *Shield) tlsFirst(p *pkt) (v Verdict) {
	defer s.guard()
	slot, i := s.slots.get()
	if slot == nil {
		s.report.unchecked(GateTLS)
		return Forward
	}
	defer s.slots.put(i, MaxName)
	s.mu.Lock()
	defer s.mu.Unlock()
	r, info := tlshello.ParseInto(p.payload(), slot, s.tcp.scratch[:])
	switch r {
	case tlshello.Done:
		return s.verdict(GateTLS, p, slot, info.NameLen, info.ECH, info.Size)
	case tlshello.Invalid:
		s.report.unchecked(GateTLS)
		return Forward
	}
	s.expireStashes()
	var st *stash
	for k := range s.tcp.stashes {
		if !s.tcp.stashes[k].used {
			st = &s.tcp.stashes[k]
			break
		}
	}
	if st == nil || len(p.payload()) > stashSize {
		s.report.unchecked(GateTLS)
		return Forward
	}
	st.used, st.flow, st.base, st.at, st.segments = true, s.flowHash(p), p.seq, s.now(), 1
	st.place(0, p.payload())
	s.tcp.active.Add(1)
	return Forward
}

// continueStash places a segment of a stashed flow; ok is false when the flow has no stash.
func (s *Shield) continueStash(p *pkt) (v Verdict, ok bool) {
	defer s.guard()
	flow := s.flowHash(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.tcp.find(flow)
	if st == nil {
		return Forward, false
	}
	offset := int(int32(p.seq - st.base))
	st.segments++
	if !st.place(offset, p.payload()) {
		s.tcp.release(st)
		s.report.unchecked(GateTLS)
		return Forward, true
	}
	prefix := st.prefix()
	slot, i := s.slots.get()
	if slot == nil {
		s.tcp.release(st)
		s.report.unchecked(GateTLS)
		return Forward, true
	}
	defer s.slots.put(i, MaxName)
	r, info := tlshello.ParseInto(st.buf[:prefix], slot, s.tcp.scratch[:])
	switch {
	case r == tlshello.Done:
		s.tcp.release(st)
		return s.verdict(GateTLS, p, slot, info.NameLen, info.ECH, info.Size), true
	case r == tlshello.Invalid, st.segments >= maxStashSegments, s.now()-st.at > stashMillis:
		s.tcp.release(st)
		s.report.unchecked(GateTLS)
	}
	return Forward, true
}

func (s *Shield) expireStashes() {
	now := s.now()
	for k := range s.tcp.stashes {
		if st := &s.tcp.stashes[k]; st.used && now-st.at > stashMillis {
			s.tcp.release(st)
			s.report.unchecked(GateTLS)
		}
	}
}

// verdict decides the flow of p on the name in slot[:n]. Called with s.mu held. A blocked TCP segment is rewritten
// into a reset toward the server and a reset goes to the device; a blocked QUIC datagram is dropped and the device
// gets a port unreachable. The flow is remembered for 10 s either way.
func (s *Shield) verdict(gate Gate, p *pkt, slot *[MaxName]byte, n int, ech bool, size int) Verdict {
	n = normalize(slot[:n])
	if n == 0 {
		s.report.unchecked(gate)
		s.sketchVerdict(gate, p, nil, Unchecked, 0, size)
		return Forward
	}
	name := slot[:n]
	m := s.set.Load().lookup(name)
	decision, service, category := s.decideMatch(m, false)
	s.report.checked(gate)
	if ech && decision == Passed && s.echPublic(name) {
		s.report.uncheckedECH.Add(1)
	}
	s.sketchVerdict(gate, p, name, decision, service, size)
	switch decision {
	case Allowed:
		s.report.allowed(gate)
		return Forward
	case Blocked:
	default:
		return Forward
	}
	s.report.blocked(gate, service, category, s.now())
	s.blocked.add(s.flowHash(p), s.now())
	if p.proto == protoUDP {
		s.toDevice(unreachableToDevice(p))
		return Drop
	}
	s.toDevice(resetToDevice(p))
	rewriteAsReset(p)
	return Forward
}

// echPublic reports whether name is a known ECH public name (the outer name of hellos whose real name is hidden):
// one on the compiled list or one the resolver saw in an HTTPS record this session.
func (s *Shield) echPublic(name []byte) bool {
	if string(name) == "cloudflare-ech.com" {
		return true
	}
	return s.sketch.echSeen(hashName(s.seed, name), s.now())
}

// NoteECHPublicName records a public_name seen in an HTTPS record's ech parameter (≤ 64 keyed hashes, 10 minutes).
func (s *Shield) NoteECHPublicName(name []byte) {
	if len(name) > MaxName {
		return
	}
	slot, i := s.slots.get()
	if slot == nil {
		return
	}
	defer s.slots.put(i, MaxName)
	n := normalize(slot[:copy(slot[:], name)])
	if n == 0 {
		return
	}
	h := hashName(s.seed, slot[:n])
	s.mu.Lock()
	s.sketch.noteECH(h, s.now())
	s.mu.Unlock()
}

var httpMethods = [...]string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

func isHTTPRequest(b []byte) bool {
	if len(b) < 4 || b[0] < 'A' || b[0] > 'Z' {
		return false
	}
	for _, m := range httpMethods {
		if len(b) >= len(m) && string(b[:len(m)]) == m {
			return true
		}
	}
	return false
}

// httpFirst reads the Host of a plain HTTP/1 request in its first segment (≤ 2 KiB of head): CONNECT's target or
// the Host header.
func (s *Shield) httpFirst(p *pkt) (v Verdict) {
	defer s.guard()
	head := p.payload()
	head = head[:min(len(head), maxHTTPHead)]
	host, ok := httpHost(head)
	if !ok {
		s.report.unchecked(GateHTTP)
		return Forward
	}
	slot, i := s.slots.get()
	if slot == nil {
		s.report.unchecked(GateHTTP)
		return Forward
	}
	defer s.slots.put(i, MaxName)
	if len(host) > MaxName {
		s.report.unchecked(GateHTTP)
		return Forward
	}
	n := copy(slot[:], host)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verdict(GateHTTP, p, slot, n, false, len(head))
}

// httpHost returns the host of an HTTP/1 request head, port removed. ok is false when the head holds none.
func httpHost(head []byte) ([]byte, bool) {
	line, rest, found := cutCRLF(head)
	if !found {
		return nil, false
	}
	if len(line) > 8 && string(line[:8]) == "CONNECT " {
		target := line[8:]
		if sp := indexByte(target, ' '); sp >= 0 {
			target = target[:sp]
		}
		host := stripPort(target)
		return host, len(host) > 0
	}
	for {
		line, rest, found = cutCRLF(rest)
		if !found || len(line) == 0 {
			return nil, false
		}
		if len(line) > 5 && equalFold(line[:5], "host:") {
			host := stripPort(trimSpace(line[5:]))
			return host, len(host) > 0
		}
	}
}

func cutCRLF(b []byte) (line, rest []byte, ok bool) {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' {
			return b[:i], b[i+2:], true
		}
	}
	return nil, nil, false
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func equalFold(b []byte, lower string) bool {
	for i := range b {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// stripPort removes a :port and the brackets of an IPv6 literal (which then never matches the catalogue).
func stripPort(b []byte) []byte {
	if len(b) > 0 && b[0] == '[' {
		return b
	}
	if c := indexByte(b, ':'); c >= 0 {
		return b[:c]
	}
	return b
}
