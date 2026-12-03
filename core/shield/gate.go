package shield

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"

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
func (st *stash) place(offset int, data []byte) (added, ok bool) {
	start, end := offset, offset+len(data)
	if start < 0 || end > stashSize {
		return false, false
	}
	pos := start
	fill := func(from, to int) {
		if from < to {
			copy(st.buf[from:to], data[from-start:to-start])
			st.high = max(st.high, to)
			added = true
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
		return added, false
	}
	copy(st.ranges[:], keep[:out])
	st.nranges = out
	return added, true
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
	// fresh are flows whose SYN the shield saw and whose stream start (ISN+1) no payload has reached yet: a later
	// segment that arrives first is placed by its offset from the stream start, so a hello whose first segment comes
	// last is still judged on that segment (DESIGN13 C3: the server never reads a hello with a hole).
	fresh  map[uint64]freshFlow
	freshN atomic.Int32
	oldest atomic.Uint32 // the oldest fresh entry's time (a lower bound): past 10 s the entries are pruned
}

type freshFlow struct{ start, at uint32 }

// Fresh-flow bounds.
const (
	maxFresh    = 256
	freshMillis = 10_000
)

func (g *tcpGate) init() { g.fresh = make(map[uint64]freshFlow, maxFresh) }

func (g *tcpGate) clear() {
	for i := range g.stashes {
		if g.stashes[i].used {
			g.stashes[i].free()
		}
	}
	g.active.Store(0)
	clear(g.scratch[:])
	clear(g.fresh)
	g.freshN.Store(0)
}

func (g *tcpGate) forget(flow uint64) {
	delete(g.fresh, flow)
	g.freshN.Store(int32(len(g.fresh)))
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
	n atomic.Int32
	// last is the time of the newest block: once it is 10 s old every entry has aged, and the per-packet check
	// stops (the ring is not emptied, only ignored).
	last    atomic.Uint32
	entries [blockedFlows]struct {
		flow uint64
		at   uint32
	}
	next int
}

func (r *flowRing) add(flow uint64, now uint32) {
	r.entries[r.next].flow, r.entries[r.next].at = flow, now
	r.next = (r.next + 1) % blockedFlows
	r.last.Store(max(now, 1))
	if r.n.Load() < blockedFlows {
		r.n.Add(1)
	}
}

// recent reports whether a block happened in the last 10 s: the one atomic load of the fast path.
func (r *flowRing) recent(now uint32) bool {
	last := r.last.Load()
	return last != 0 && now-last < blockedMillis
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
	r.last.Store(0)
}

// looksLikeHello reports whether a TCP payload starts a TLS handshake record holding a ClientHello.
func looksLikeHello(b []byte) bool {
	return len(b) >= 1 && b[0] == 0x16 && (len(b) < 2 || b[1] == 3) && (len(b) < 6 || b[5] == 1)
}

func (s *Shield) outTCP(p *pkt) Verdict {
	payload := p.payload()
	if s.blocked.recent(s.now()) {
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
	if p.flags&(tcpSYN|tcpACK) == tcpSYN {
		if s.steer.Load() != nil && s.steerSYN(p) {
			return Drop
		}
		s.noteSYN(p)
	}
	if len(payload) == 0 {
		if p.flags&(tcpRST|tcpFIN) != 0 && (s.tcp.active.Load() > 0 || s.tcp.freshN.Load() > 0) {
			s.endTCP(p)
		}
		return Forward
	}
	if n := s.tcp.freshN.Load(); n > 0 && s.now()-s.tcp.oldest.Load() > freshMillis {
		s.pruneFresh() // SYNs that never carried data: the slow path stops once they age
	}
	if s.tcp.active.Load() > 0 || s.tcp.freshN.Load() > 0 {
		if v, ok := s.slowTCP(p); ok {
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

// dataSeq is the sequence number of the segment's first payload byte (a SYN carrying data, TCP Fast Open, numbers it
// one past the ISN).
func dataSeq(p *pkt) uint32 {
	if p.flags&tcpSYN != 0 {
		return p.seq + 1
	}
	return p.seq
}

// noteSYN remembers a device SYN's stream start.
func (s *Shield) noteSYN(p *pkt) {
	defer s.guard()
	flow := s.flowHash(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return
	}
	now := s.now()
	if len(s.tcp.fresh) >= maxFresh {
		for k, f := range s.tcp.fresh {
			if now-f.at > freshMillis {
				delete(s.tcp.fresh, k)
			}
		}
	}
	if len(s.tcp.fresh) < maxFresh {
		if len(s.tcp.fresh) == 0 {
			s.tcp.oldest.Store(now)
		}
		s.tcp.fresh[flow] = freshFlow{start: p.seq + 1, at: now}
	}
	s.tcp.freshN.Store(int32(len(s.tcp.fresh)))
}

// pruneFresh drops fresh entries older than 10 s and records the oldest remaining one.
func (s *Shield) pruneFresh() {
	defer s.guard()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	oldest := now
	for k, f := range s.tcp.fresh {
		if now-f.at > freshMillis {
			delete(s.tcp.fresh, k)
			continue
		}
		if now-f.at > now-oldest {
			oldest = f.at
		}
	}
	s.tcp.oldest.Store(oldest)
	s.tcp.freshN.Store(int32(len(s.tcp.fresh)))
}

// endTCP forgets a flow's stash and fresh entry on its FIN or RST.
func (s *Shield) endTCP(p *pkt) {
	defer s.guard()
	flow := s.flowHash(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.tcp.find(flow); st != nil {
		s.tcp.release(st)
	}
	s.tcp.forget(flow)
}

// slowTCP handles a payload segment while stashes or fresh flows exist. ok is false when the segment is the stream
// start of its flow (or of a flow the shield knows nothing of): the in-order path then judges it.
func (s *Shield) slowTCP(p *pkt) (v Verdict, ok bool) {
	defer s.guard()
	flow := s.flowHash(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return Forward, true
	}
	if st := s.tcp.find(flow); st != nil {
		return s.stashSegment(st, p), true
	}
	f, fresh := s.tcp.fresh[flow]
	if !fresh {
		return Forward, false
	}
	now := s.now()
	offset := int(int32(dataSeq(p) - f.start))
	switch {
	case now-f.at > freshMillis:
		s.tcp.forget(flow)
		return Forward, false
	case offset == 0:
		s.tcp.forget(flow) // the stream starts here: the in-order path takes it
		return Forward, false
	case offset < 0 || offset+len(p.payload()) > stashSize:
		return Forward, true
	}
	// A later segment before the stream start: hold its bytes (the segment itself passes; the server cannot read
	// past the hole) until the start arrives.
	st := s.newStash(flow, f.start)
	s.tcp.forget(flow)
	if st == nil {
		return Forward, true
	}
	st.place(offset, p.payload())
	st.segments = 1
	return Forward, true
}

// newStash takes a free stash (expiring old ones first) for flow with stream start base; nil when none is free.
func (s *Shield) newStash(flow uint64, base uint32) *stash {
	s.expireStashes()
	for k := range s.tcp.stashes {
		if st := &s.tcp.stashes[k]; !st.used {
			st.used, st.flow, st.base, st.at, st.segments = true, flow, base, s.now(), 0
			s.tcp.active.Add(1)
			return st
		}
	}
	return nil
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
	if s.closed.Load() {
		return Forward
	}
	r, info := tlshello.ParseInto(p.payload(), slot, s.tcp.scratch[:])
	if r != tlshello.Done {
		clear(s.tcp.scratch[:]) // a second guard: ParseInto zeroes what it gathered on every exit
	}
	switch r {
	case tlshello.Done:
		return s.verdict(GateTLS, p, slot, info.NameLen, info.ECH, info.Size)
	case tlshello.Invalid:
		s.report.unchecked(GateTLS)
		return Forward
	}
	if len(p.payload()) > stashSize {
		s.report.unchecked(GateTLS)
		return Forward
	}
	st := s.newStash(s.flowHash(p), dataSeq(p))
	if st == nil {
		s.report.unchecked(GateTLS)
		return Forward
	}
	st.place(0, p.payload())
	st.segments = 1
	return Forward
}

// stashSegment places a segment of a stashed flow and judges the flow once the stream's first bytes are complete:
// a ClientHello, or an HTTP/1 head with its Host. Called with s.mu held. Only segments that add bytes count toward
// the four-segment bound (retransmissions do not).
func (s *Shield) stashSegment(st *stash, p *pkt) Verdict {
	offset := int(int32(dataSeq(p) - st.base))
	added, ok := st.place(offset, p.payload())
	if added {
		st.segments++
	}
	prefix := st.prefix()
	head := st.buf[:prefix]
	hello := prefix > 0 && looksLikeHello(head)
	switch {
	case !ok:
		s.releaseStash(st, hello)
		return Forward
	case prefix == 0:
		if st.segments >= maxStashSegments || s.now()-st.at > stashMillis {
			s.releaseStash(st, false)
		}
		return Forward
	case !hello && !isHTTPRequest(head):
		s.releaseStash(st, false) // not a stream the gates read
		return Forward
	}
	slot, i := s.slots.get()
	if slot == nil {
		s.releaseStash(st, true)
		return Forward
	}
	defer s.slots.put(i, MaxName)
	if hello {
		r, info := tlshello.ParseInto(head, slot, s.tcp.scratch[:])
		if r != tlshello.Done {
			clear(s.tcp.scratch[:])
		}
		switch {
		case r == tlshello.Done:
			s.tcp.release(st)
			return s.verdict(GateTLS, p, slot, info.NameLen, info.ECH, info.Size)
		case r == tlshello.Invalid, st.segments >= maxStashSegments, s.now()-st.at > stashMillis:
			s.releaseStash(st, true)
		}
		return Forward
	}
	head = head[:min(len(head), maxHTTPHead)]
	if host, ok := httpHost(head); ok && len(host) <= MaxName {
		n := copy(slot[:], host)
		s.tcp.release(st)
		return s.verdict(GateHTTP, p, slot, n, false, len(head))
	}
	if headComplete(head) || len(head) == maxHTTPHead || st.segments >= maxStashSegments || s.now()-st.at > stashMillis {
		s.tcp.release(st)
		s.report.unchecked(GateHTTP)
	}
	return Forward
}

// releaseStash frees a stash; a stash that held the start of a hello is counted unchecked.
func (s *Shield) releaseStash(st *stash, hello bool) {
	s.tcp.release(st)
	if hello {
		s.report.unchecked(GateTLS)
	}
}

func (s *Shield) expireStashes() {
	now := s.now()
	for k := range s.tcp.stashes {
		if st := &s.tcp.stashes[k]; st.used && now-st.at > stashMillis {
			prefix := st.prefix()
			s.releaseStash(st, prefix > 0 && looksLikeHello(st.buf[:prefix]))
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
	decision, service, category := s.decideName(name)
	never := decision == Passed && s.set.Load().lookup(name).never
	if decision == Passed && !never && s.suspectDecided(name) {
		decision, category = Blocked, trackerdata.Suspect
		if !s.config.Strict && s.now() < s.pauseUntil.Load() || s.lookalikeAllowed.Load() {
			decision = Allowed // a pause, or this connection's 放行 of the experimental blocks
		}
	}
	s.report.checked(gate)
	if ech && decision == Passed && s.echPublic(name) {
		s.report.uncheckedECH.Add(1)
	}
	s.sketchVerdict(gate, p, name, decision, service, size)
	if !never {
		s.suspectVerdict(p, name, decision)
	}
	switch decision {
	case Observed:
		s.report.observed(gate)
		return Forward
	case Allowed:
		s.report.allowed(gate)
		return Forward
	case Blocked:
		s.report.blocked(gate, service, category, s.now())
	default:
		// C8: an app's own DoH or HTTPDNS endpoint, refused while the steering is armed (dns track decides). Never
		// this session's own hosts; nothing during a pause or this connection's 放行 of the experimental features.
		st := s.steerParked()
		if st == nil || s.set.Load().lookup(name).session || !st.RefuseListed(name) {
			return Forward
		}
		s.report.ownDNS.Add(1)
	}
	return s.reset(p)
}

// reset ends the flow of p, which must not reach the server: a TCP segment is rewritten into a reset toward the
// server and the device gets a reset; a UDP datagram is dropped and the device gets a port unreachable. The flow is
// remembered for 10 s (TCP in the blocked ring, QUIC by its caller per connection). Called with s.mu held.
func (s *Shield) reset(p *pkt) Verdict {
	if p.proto == protoUDP { // a QUIC connection's block is kept in the QUIC gate's decided table, per connection
		s.toDevice(unreachableToDevice(p))
		return Drop
	}
	s.blocked.add(s.flowHash(p), s.now())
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
		if headComplete(head) || len(p.payload()) >= maxHTTPHead {
			s.report.unchecked(GateHTTP)
			return Forward
		}
		// The head continues in later segments: stash it until the Host arrives.
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed.Load() {
			return Forward
		}
		st := s.newStash(s.flowHash(p), dataSeq(p))
		if st == nil {
			s.report.unchecked(GateHTTP)
			return Forward
		}
		st.place(0, p.payload())
		st.segments = 1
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
	if s.closed.Load() {
		return Forward
	}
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

// cutCRLF cuts one line ending in CRLF or a bare LF (servers accept both).
func cutCRLF(b []byte) (line, rest []byte, ok bool) {
	for i := range b {
		if b[i] == '\n' {
			line = b[:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			return line, b[i+1:], true
		}
	}
	return nil, nil, false
}

// headComplete reports whether an HTTP/1 head has ended (an empty line).
func headComplete(head []byte) bool {
	for rest := head; ; {
		line, next, ok := cutCRLF(rest)
		if !ok {
			return false
		}
		if len(line) == 0 && len(rest) != len(head) {
			return true
		}
		rest = next
	}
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

type steerSlot struct{ s Steerer }

// SetSteerer attaches C8's Steerer (nil detaches it: today's behaviour).
func (s *Shield) SetSteerer(st Steerer) {
	if st == nil {
		s.steer.Store(nil)
		return
	}
	s.steer.Store(&steerSlot{st})
}

// steerParked returns the Steerer unless a non-strict pause or this connection's 放行 of the experimental features
// is in force (C8's refusals are an experimental block).
func (s *Shield) steerParked() Steerer {
	st := s.steerer()
	if st == nil || !s.config.Strict && s.now() < s.pauseUntil.Load() || s.lookalikeAllowed.Load() {
		return nil
	}
	return st
}

// steerSYN feeds C8's valve with a new TCP flow and refuses one to a refused port (853): the device gets a reset.
func (s *Shield) steerSYN(p *pkt) (refused bool) {
	defer s.guard()
	st := s.steerer()
	if st == nil {
		return false
	}
	st.FlowStarted()
	if parked := s.steerParked(); parked == nil || !parked.RefusePort(p.dport) {
		return false
	}
	s.report.ownDNS.Add(1)
	s.toDevice(resetToDevice(p))
	return true
}

// steerDatagram refuses a UDP flow to a refused port (853, DNS over QUIC): the device gets a port unreachable.
func (s *Shield) steerDatagram(p *pkt) (refused bool) {
	defer s.guard()
	st := s.steerParked()
	if st == nil || !st.RefusePort(p.dport) {
		return false
	}
	s.report.ownDNS.Add(1)
	s.toDevice(unreachableToDevice(p))
	return true
}

func (s *Shield) steerer() Steerer {
	if slot := s.steer.Load(); slot != nil {
		return slot.s
	}
	return nil
}
