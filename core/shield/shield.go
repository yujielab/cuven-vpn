package shield

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/maphash"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// Config is how a tunnel session sets up its shield.
type Config struct {
	// Strict is 高安全模式: no pause, and only this session's 放行 (never the remembered list).
	Strict bool
	// DNSInPlace answers port-53 queries for listed names in place, as the server they were sent to (标准 only, v1
	// mechanism A). Other DNS passes through.
	DNSInPlace bool
	// CNAME drops a port-53 answer passing through whose CNAME or HTTPS/SVCB alias chain reaches a listed or cloaking
	// zone, and answers NODATA instead (C5 where the in-place layer serves).
	CNAME bool
	// SessionHosts are this session's own hosts (relay, DoH, module source, speed test): never blocked.
	SessionHosts []string
	// Brands, when set, turns on the IDN look-alike block (C9 (1), 实验性): nil is off.
	Brands *Brands
	// Personal, when set, turns on the personal look-alike shield (C9 (2), 实验性, opt-in): nil is off.
	Personal Registrable
	// Catalog and Version: the tracker-core payload in force; nil means the built-in.
	Catalog *trackerdata.Catalog
	Version int
}

// Limits of the gates (DESIGN13 C3, §7.1).
const (
	deviceQueueSize = 256
	blockedFlows    = 256
	blockedMillis   = 10_000
)

// Shield is one tunnel session's privacy shield. It implements Hooks; core/mobile attaches it to the engine. Its
// methods are safe for concurrent use. Nothing in it opens a socket, reads a file or logs (I1).
type Shield struct {
	set    atomic.Pointer[Set]
	config Config
	start  time.Time
	clock  func() uint32 // milliseconds since start; replaced in tests
	seed   maphash.Seed  // the session key of flow and name hashes (I8)
	slots  nameSlots
	report report
	look   lookalikeScratch
	mine   personal

	fault  atomic.Bool
	closed atomic.Bool

	// Control (C6): pause until (session millis), the remembered and the session's 放行 service ids.
	pauseUntil atomic.Uint32
	revision   atomic.Int64
	allowed    atomic.Pointer[allowedSet] // bit per service id, bound to its set; swapped whole by Apply
	applyMu    sync.Mutex                 // one Apply at a time, so a later revision's 放行 is the one left
	// allowedRefs and sessionIDs are the last applied 放行 (under applyMu), re-checked when the catalogue changes.
	allowedRefs []ServiceRef
	sessionRefs []ServiceRef
	swapped     bool // a catalogue was swapped in live (SetCatalog): bare session ids no longer count
	// lookalikeAllowed is this connection's 放行 of the experimental blocks (C9 look-alikes, C7 suspects), which
	// carry no catalogue service id to 放行 one by one: the undo DESIGN13 §2.3 asks for, also in 高安全模式.
	lookalikeAllowed atomic.Bool

	mu      sync.Mutex // the slow paths below
	tcp     tcpGate
	quic    quicGate
	blocked flowRing
	sketch  sketch
	suspect suspectState
	steer   atomic.Pointer[steerSlot]

	devMu  sync.Mutex
	dev    [][]byte
	ready  chan struct{}
	signal func()
}

// New starts a shield.
func New(config Config) *Shield {
	s := &Shield{config: config, start: time.Now(), seed: maphash.MakeSeed(), ready: make(chan struct{}, 1)}
	s.mine.seed = maphash.MakeSeed()
	s.clock = func() uint32 { return uint32(time.Since(s.start).Milliseconds()) }
	catalog, version := config.Catalog, config.Version
	if catalog == nil {
		catalog, version = trackerdata.Builtin(), trackerdata.BuiltinVersion
	}
	s.set.Store(NewSet(catalog, version, config.SessionHosts))
	s.tcp.init()
	s.quic.init()
	return s
}

// SetCatalog swaps in a new catalogue (a module update applied live); flows already decided keep their verdict.
func (s *Shield) SetCatalog(c *trackerdata.Catalog, version int) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	set := NewSet(c, version, s.config.SessionHosts)
	// Remembered and session pairs are re-checked against the new names; bare session ids stop counting (they came
	// from the old catalogue's report).
	// The 放行 bits are bound to the set they were built for: between the two stores a reader's match from either
	// set finds bits of the other and is allowed nothing (fail closed), never a reused id's 放行.
	s.swapped = true
	s.set.Store(set)
	s.storeAllowed(set)
}

func (s *Shield) now() uint32 { return s.clock() }

// guard turns a panic on a slow path into the reported fault state (I2): the shield then passes everything.
func (s *Shield) guard() {
	if recover() != nil {
		s.fault.Store(true)
	}
}

// active reports whether the gates judge packets at all.
func (s *Shield) active() bool { return !s.fault.Load() && !s.closed.Load() }

// Decide is the one decision on a name (DESIGN13 I6), shared by the gates and the resolver: never-block floor and
// this session's hosts → Allowed when also listed, else Passed; pause → Allowed; 放行 → Allowed; catalogue hit →
// Blocked; anything else Passed. name must be normalized (lowercase, no trailing dot).
func (s *Shield) Decide(name []byte) (Decision, uint16, trackerdata.Category) {
	return s.decideName(name)
}

func (s *Shield) decideMatch(m match, cloak bool) (Decision, uint16, trackerdata.Category) {
	// The listed attributes decide, unless the alias walk (cloak) reaches a cloaking zone whose service blocks.
	service, category, verified := m.service, m.category, m.verified
	viaCloak := cloak && m.cloak && (!m.listed || !m.verified && m.cloakVerified)
	if viaCloak {
		service, category, verified = m.cloakService, trackerdata.Cloaked, m.cloakVerified
	}
	switch {
	case !m.listed && !viaCloak:
		return Passed, 0, 0
	case m.never:
		return Allowed, service, category
	case !s.config.Strict && s.now() < s.pauseUntil.Load():
		return Allowed, service, category
	case s.isAllowed(m.set, service):
		return Allowed, service, category
	case !verified:
		return Observed, service, category // documented evidence only: counted, never blocked
	}
	return Blocked, service, category
}

// decideName is Decide plus the look-alike check (C9 (1), when on): an unlisted name that looks like a brand on a
// domain the brand does not own is Blocked, category lookalike, service 0; a pause still passes it.
func (s *Shield) decideName(name []byte) (Decision, uint16, trackerdata.Category) {
	m := s.set.Load().lookup(name)
	decision, service, category := s.decideMatch(m, false)
	if decision != Passed || m.never {
		return decision, service, category
	}
	hit := false
	if s.config.Brands != nil {
		_, hit = s.config.Brands.lookalike(name, &s.look)
	}
	if !hit && s.config.Personal != nil {
		hit = s.mine.observe(name, s.config.Personal, s.now())
	}
	if !hit {
		return decision, service, category
	}
	if !s.config.Strict && s.now() < s.pauseUntil.Load() || s.lookalikeAllowed.Load() {
		return Allowed, 0, trackerdata.Lookalike
	}
	return Blocked, 0, trackerdata.Lookalike
}

// Listed reports whether the catalogue lists name, whatever a pause or 放行 says: the 例外网络 carve-out (a listed
// name is never exempt, DESIGN13 §5.1).
func (s *Shield) Listed(name []byte) bool {
	m := s.set.Load().lookup(name)
	return m.listed && !m.never
}

// allowedSet is the 放行 bitmap (a bit per service id) and the set whose names it was checked against.
type allowedSet struct {
	set  *Set
	bits [1024]uint64
}

// storeAllowed builds the 放行 bitmap for set aside and swaps it in (readers never see a half-built one). A pair
// counts only when set's catalogue names its id the same; a bare session id (the form before pairs, from this
// connection's report) only while no catalogue has been swapped in live. Called with applyMu held.
func (s *Shield) storeAllowed(set *Set) {
	a := &allowedSet{set: set}
	add := func(r ServiceRef) {
		if r.ID != 0 && (r.Bare && !s.swapped || !r.Bare && r.Name != "" && set.serviceName(r.ID) == r.Name) {
			a.bits[r.ID/64] |= 1 << (r.ID % 64)
		}
	}
	for _, r := range s.allowedRefs {
		if !r.Bare { // a remembered 放行 is always a pair
			add(r)
		}
	}
	for _, r := range s.sessionRefs {
		add(r)
	}
	s.allowed.Store(a)
}

// isAllowed reports whether id is 放行ed for a match taken from set: bits built for another set allow nothing.
func (s *Shield) isAllowed(set *Set, id uint16) bool {
	a := s.allowed.Load()
	return id != 0 && a != nil && a.set == set && a.bits[id/64]&(1<<(id%64)) != 0
}

// Control is the app's control message (DESIGN13 C6): {rev, pause, allowed, session, clear}.
type Control struct {
	Rev int64 `json:"rev"`
	// Pause is seconds to pause (≤ 600); 0 ends a pause. Ignored in 高安全模式.
	Pause int `json:"pause"`
	// Allowed are the remembered 放行s as (id, name) pairs (ignored in 高安全模式): a pair 放行s its service only
	// while the catalogue in force names that id so (a reused or unknown id stays blocked). A bare id, the form
	// before pairs, 放行s nothing (fail closed). Session are this connection's 放行s: pairs (checked the same way), or
	// bare ids from this shield's own report, which count only until a catalogue is swapped in live.
	Allowed ServiceRefs `json:"allowed"`
	Session ServiceRefs `json:"session"`
	// Clear wipes the report and the session's hashed sets.
	Clear bool `json:"clear"`
	// AllowExperimental 放行s the experimental blocks (look-alikes, suspects) for this connection.
	AllowExperimental bool `json:"allowExperimental"`
}

// ServiceRef is a remembered 放行: a catalogue service id and the service's name when the user allowed it. It
// decodes {"id":17,"name":"…"} and, for one release, a bare id (Bare: never 放行s).
type ServiceRef struct {
	ID   uint16 `json:"id"`
	Name string `json:"name"`
	Bare bool   `json:"-"`
}

// UnmarshalJSON accepts a pair object or a bare id.
func (r *ServiceRef) UnmarshalJSON(b []byte) error {
	var id uint16
	if err := json.Unmarshal(b, &id); err == nil {
		*r = ServiceRef{ID: id, Bare: true}
		return nil
	}
	type pair ServiceRef
	var p pair
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = ServiceRef(p)
	r.Bare = false
	return nil
}

// MaxAllowed caps the 放行 pairs (remembered, and this connection's) a control message may carry; a longer list is
// dropped whole.
const MaxAllowed = 1024

// ServiceRefs is a 放行 list that counts while it decodes: at element MaxAllowed+1 it stops and decodes as an empty
// list (dropped whole), so a control message's byte cap also bounds its memory.
type ServiceRefs []ServiceRef

// UnmarshalJSON decodes null or an array of ServiceRef.
func (rs *ServiceRefs) UnmarshalJSON(b []byte) error {
	*rs = nil
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if d, ok := t.(json.Delim); !ok || d != '[' {
		return errors.New("shield: a 放行 list is not an array")
	}
	var refs []ServiceRef
	for dec.More() {
		if len(refs) == MaxAllowed {
			// One element too many: the list is dropped whole. json.Unmarshal has already checked that the value
			// is well formed, so the rest is not read at all.
			return nil
		}
		var r ServiceRef
		if err := dec.Decode(&r); err != nil {
			return err
		}
		refs = append(refs, r)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*rs = refs
	return nil
}

// MaxPauseSeconds caps a pause.
const MaxPauseSeconds = 600

// Apply applies a control message; a revision not above the last applied is ignored (higher rev wins). It reports
// whether the message was applied.
func (s *Shield) Apply(c Control) bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	for {
		last := s.revision.Load()
		if c.Rev <= last {
			return false
		}
		if s.revision.CompareAndSwap(last, c.Rev) {
			break
		}
	}
	if !s.config.Strict {
		pause := min(max(c.Pause, 0), MaxPauseSeconds)
		if pause == 0 {
			s.pauseUntil.Store(0)
		} else {
			s.pauseUntil.Store(s.now() + uint32(pause)*1000)
		}
	}
	allowed := c.Allowed
	if s.config.Strict || len(allowed) > MaxAllowed {
		allowed = nil
	}
	session := c.Session
	if len(session) > MaxAllowed {
		session = nil
	}
	s.allowedRefs, s.sessionRefs = slices.Clone(allowed), slices.Clone(session)
	s.storeAllowed(s.set.Load())
	s.lookalikeAllowed.Store(c.AllowExperimental)
	if c.Clear {
		s.Clear()
	}
	return true
}

// Clear wipes the report, the recent-block ring and the session's hashed sets (I8).
func (s *Shield) Clear() {
	s.report.clear()
	s.mu.Lock()
	s.blocked.clear()
	s.sketch.clear()
	s.suspect.flows = [suspectFlows]suspectFlow{}
	s.suspect.names = [suspectNames]struct {
		hash uint64
		at   uint32
	}{}
	s.suspect.n.Store(0)
	s.suspect.count.Store(0)
	s.mu.Unlock()
	s.mine.clear()
}

// Stats returns the report.
func (s *Shield) Stats() Stats {
	set := s.set.Load()
	st := Stats{V: 1, State: "on", Strict: s.config.Strict, Version: set.Version, Services: set.services, Revision: s.revision.Load()}
	now := s.now()
	if until := s.pauseUntil.Load(); !s.config.Strict && now < until {
		st.State, st.PauseSeconds = "paused", int((until-now+999)/1000)
	}
	if s.fault.Load() {
		st.State = "fault"
	}
	s.report.stats(&st)
	st.Suspect = s.suspect.count.Load()
	// The app polls Stats: the age bounds of the session's hashed sets hold even while no traffic checks them.
	s.mine.sweep(now)
	s.mu.Lock()
	s.sweepSuspect()
	s.mu.Unlock()
	return st
}

// StatsJSON is Stats as JSON.
func (s *Shield) StatsJSON() string { return marshal(s.Stats()) }

// RecentJSON returns the recent-block ring (D-12) for the provider message: never for the 统计中转.
func (s *Shield) RecentJSON() string { return marshal(s.report.recent(s.now())) }

// Close stops the shield: everything passes, the session's sets and queue are wiped.
func (s *Shield) Close() {
	s.closed.Store(true)
	s.Clear()
	s.mu.Lock()
	s.tcp.clear()
	s.quic.clear()
	s.mu.Unlock()
	s.devMu.Lock()
	s.dev = nil
	s.devMu.Unlock()
}

// toDevice queues a packet the shield hands the device (a reset, an ICMP error, a DNS answer). A full queue drops it:
// the device then times out instead of failing fast, never anything worse.
func (s *Shield) toDevice(packet []byte) {
	s.devMu.Lock()
	if len(s.dev) < deviceQueueSize && !s.closed.Load() {
		s.dev = append(s.dev, packet)
	} else {
		clear(packet) // dropped: it may hold a name (a DNS answer)
	}
	s.devMu.Unlock()
	select {
	case s.ready <- struct{}{}:
	default:
	}
}

// Ready is signalled when packets for the device are queued.
func (s *Shield) Ready() <-chan struct{} { return s.ready }

// DevicePackets drains the queue in the engine's batch format (each packet preceded by its 16-bit length), or returns
// nil when it is empty.
func (s *Shield) DevicePackets() []byte {
	s.devMu.Lock()
	queued := s.dev
	s.dev = nil
	s.devMu.Unlock()
	if len(queued) == 0 {
		return nil
	}
	size := 0
	for _, p := range queued {
		size += 2 + len(p)
	}
	batch := make([]byte, 0, size)
	for _, p := range queued {
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(p)))
		batch = append(batch, p...)
		clear(p)
	}
	return batch
}

// flowHash is the session-keyed hash of a packet's flow, the same in both directions.
func (s *Shield) flowHash(p *pkt) uint64 {
	var h maphash.Hash
	h.SetSeed(s.seed)
	a, b := p.src(), p.dst()
	pa, pb := p.sport, p.dport
	if string(a) > string(b) || string(a) == string(b) && pa > pb {
		a, b, pa, pb = b, a, pb, pa
	}
	h.Write(a)
	h.Write(b)
	var ports [5]byte
	binary.BigEndian.PutUint16(ports[0:2], pa)
	binary.BigEndian.PutUint16(ports[2:4], pb)
	ports[4] = p.proto
	h.Write(ports[:])
	return h.Sum64()
}

// Intercept and Divert belong to the in-core resolver: core/mobile's hooks composer (composerOf, dns track) puts the
// resolver's Intercept and Divert and the shield's Outbound and Inbound into the one shield.Hooks the engine holds
// (lead decision). The shield itself takes no packet out of the path.
func (s *Shield) Intercept(packet []byte) bool { return false }

// Divert: see Intercept.
func (s *Shield) Divert(packet []byte) bool { return false }

// Outbound judges a device packet the policy allowed (Hooks).
func (s *Shield) Outbound(packet []byte) Verdict {
	if !s.active() {
		return Forward
	}
	var p pkt
	if !parse(packet, &p) {
		return Forward
	}
	if s.sketch.on.Load() || s.suspect.n.Load() > 0 {
		s.sketchCount(&p, true)
	}
	switch p.proto {
	case protoTCP:
		return s.outTCP(&p)
	case protoUDP:
		return s.outUDP(&p)
	}
	return Forward
}

// Inbound judges a packet for the device (Hooks): CNAME checks on answers still passing through the tunnel.
func (s *Shield) Inbound(packet []byte) Verdict {
	if !s.active() {
		return Forward
	}
	var p pkt
	if !parse(packet, &p) {
		return Forward
	}
	if s.sketch.on.Load() || s.suspect.n.Load() > 0 {
		s.sketchCount(&p, false)
	}
	if p.proto == protoUDP && p.sport == 53 && s.config.CNAME {
		return s.inDNS(&p)
	}
	return Forward
}

var _ Hooks = (*Shield)(nil)

// DecideName is Decide for a name the caller holds as a string (the exemption layer parses DNS with x/net): the name
// is copied into a slot, normalized and decided there, and the slot zeroed.
func (s *Shield) DecideName(name string) (Decision, uint16, trackerdata.Category) {
	slot, i := s.slots.get()
	if slot == nil || len(name) > MaxName {
		if slot != nil {
			s.slots.put(i, 0)
		}
		return Passed, 0, 0
	}
	defer s.slots.put(i, MaxName)
	n := normalize(slot[:copy(slot[:], name)])
	if n == 0 {
		return Passed, 0, 0
	}
	return s.Decide(slot[:n])
}

// DecideQuery decides a query name the exemption layer's resolver answers (DESIGN13 C4 mechanism B) and counts it in
// the report's dns gate, as the in-place layer and the resolver do. It reports whether the query gets the blocked
// answer; a faulted or closed shield blocks nothing (「出现故障，已全部放行」).
func (s *Shield) DecideQuery(name string) (blocked bool) {
	if !s.active() {
		return false
	}
	defer s.guard()
	decision, service, category := s.DecideName(name)
	s.report.checked(GateDNS)
	switch decision {
	case Blocked:
		s.report.blocked(GateDNS, service, category, s.now())
		return true
	case Allowed:
		s.report.allowed(GateDNS)
	case Observed:
		s.report.observed(GateDNS)
	}
	return false
}

// ListedName is Listed for a string name.
func (s *Shield) ListedName(name string) bool {
	slot, i := s.slots.get()
	if slot == nil || len(name) > MaxName {
		if slot != nil {
			s.slots.put(i, 0)
		}
		// No slot: say listed, so the name is not exempt (the safe direction: it stays in the tunnel).
		return true
	}
	defer s.slots.put(i, MaxName)
	n := normalize(slot[:copy(slot[:], name)])
	return n != 0 && s.Listed(slot[:n])
}

// The catalogue in force for new shields: the active tracker-core module (core/modules' kind sets it), else nil for
// the built-in.
var current atomic.Pointer[catalogVersion]

type catalogVersion struct {
	c       *trackerdata.Catalog
	version int
}

// UseCatalog sets the catalogue new shields start with; nil returns to the built-in.
func UseCatalog(c *trackerdata.Catalog, version int) {
	if c == nil {
		current.Store(nil)
		return
	}
	current.Store(&catalogVersion{c, version})
}

// CurrentCatalog returns the catalogue UseCatalog set, or nil and 0 for the built-in.
func CurrentCatalog() (*trackerdata.Catalog, int) {
	if cv := current.Load(); cv != nil {
		return cv.c, cv.version
	}
	return nil, 0
}
