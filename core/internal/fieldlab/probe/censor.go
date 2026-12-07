//go:build fieldlab && advlab

package probe

import (
	"context"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/fet"
	"github.com/yujielab/cuven-vpn/core/mirage"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Verdict is what the censor does with one packet.
type Verdict int

const (
	// Pass forwards the packet.
	Pass Verdict = iota
	// Drop discards it (a blackhole: the flow times out).
	Drop
	// Reset discards it and, for TCP, answers its sender with a RST (the bridge injects it; for UDP it is a Drop).
	Reset
)

func (v Verdict) String() string { return [...]string{"pass", "drop", "reset"}[v] }

// Rules configure a Censor. The zero value censors nothing. Each rule's basis is in rules.go; every duration and
// rate without a published figure is a lab parameter, stated as such in every report.
type Rules struct {
	// Name labels the censor in reports.
	Name string
	// Action is what a blocked flow's packets get: Drop (default) or Reset.
	Action Verdict

	// SNIAllow, when not nil, is an allow list: a TLS or QUIC flow whose SNI is not on it (or that has none) is
	// blocked. Entries match the name or, with a leading ".", any name under it.
	SNIAllow []string
	// SNIResolve, with SNIAllow, adds the name-to-IP check: an allowed SNI must resolve (in this table, the
	// censor's own resolver) to the server's address, or the flow is blocked.
	SNIResolve map[string][]netip.Addr
	// Whitelist passes only flows whose first flight is an allowed protocol: TLS, HTTP and DNS, plus QUIC with
	// WhitelistQUIC. With WhitelistPorts set, only flows to those server ports are judged (Bock et al.: 53, 80
	// and 443); flows to other ports pass.
	Whitelist      bool
	WhitelistPorts []uint16
	WhitelistQUIC  bool
	// ByteBudget, when > 0, blocks a TCP flow once the server has sent more payload bytes than this.
	ByteBudget int
	// QUICBlock blocks QUIC flows whose Initial names an SNI on QUICBlockSNI (nil: every QUIC Initial read).
	QUICBlock    bool
	QUICBlockSNI []string
	// QUICResidual, when > 0, also blocks the UDP of the (client IP, server IP, server port) triple for that long
	// after a QUIC block, from any client port (Zohaib et al.: 180 s); a spoofed Initial can set it off.
	QUICResidual time.Duration
	// QUICFlowIdle, when > 0, is how long the censor keeps a UDP flow's state (Zohaib et al.: 60 s): a flow silent
	// longer is a new flow, judged again on its next datagram, which must be a client Initial to be read.
	QUICFlowIdle time.Duration
	// QUICPortExempt passes, unread, a UDP flow whose client port is at most its server port (Zohaib et al.).
	QUICPortExempt bool
	// QUICReassemble reads a QUIC ClientHello spread over the flow's first maxReassembled datagrams (a large
	// post-quantum key share) before judging the flow; the datagrams before the last pass. An upper-bound variant:
	// Zohaib et al. found the GFW reads the first datagram only (rules.go, GFWReassembling).
	QUICReassemble bool
	// FET blocks fully encrypted first flights (Wu et al.), each with probability FETRate (0: always), and then
	// every flow from that client address to that server endpoint for FETResidual.
	FET         bool
	FETRate     float64
	FETResidual time.Duration

	// Prober, when set, is probe-then-block: a flow whose first flight ProbeWhen selects (nil: every decided flow)
	// gets its server endpoint probed, at most once per ReprobeAfter; when the prober judges it a proxy, the server
	// endpoint is blocked for BlockFor, for every client.
	Prober       Prober
	ProbeWhen    func(FirstFlight) bool
	ProbeDelay   time.Duration // how long after the flow the probes start
	ReprobeAfter time.Duration
	BlockFor     time.Duration

	// Seed makes FETRate's draws repeatable.
	Seed uint64
	// Now is the censor's clock for probe results (default time.Now); packets carry their own time.
	Now func() time.Time
}

// Prober judges a server endpoint by probing it, as a censor's active prober does. exempt must be called with the
// prober's own local endpoint of each connection it opens, before it sends anything on it, so the censor passes its
// own probes.
type Prober interface {
	Probe(ctx context.Context, server netip.AddrPort, first FirstFlight, exempt func(netip.AddrPort)) (block bool, reason string)
}

// Event is one censor action, for the cell's report. Addresses are lab addresses.
type Event struct {
	At     time.Time
	Rule   string
	Server netip.AddrPort
	SNI    string
	Reason string
}

// Censor is a stateful middlebox: it reads every packet a lab bridge moves (Packet) and blocks per its Rules.
type Censor struct {
	rules Rules
	now   func() time.Time

	mu       sync.Mutex
	rng      *rand.Rand
	flows    map[flowKey]*flow
	blocked  map[netip.AddrPort]time.Time // server endpoint → until
	residual map[residualKey]time.Time    // FET residual blocks
	// evicted holds the blocked flows the ring forgot, until their block would lapse (blockedFlowMemory), so a flood
	// of new flows cannot unblock a flow by pushing it out of the table.
	evicted map[flowKey]time.Time
	exempt  map[netip.AddrPort]bool      // the prober's own endpoints
	probed  map[netip.AddrPort]time.Time // last probe start per server endpoint
	events  []Event
	order   []flowKey // flows in insertion order: a ring of maxFlows, oldest at head
	head    int
	sweepAt int // the time-keyed maps are swept when their total reaches this
	// reassembling counts the flows whose ClientHello QUICReassemble is reading.
	reassembling int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	jobs   chan probeJob
}

type residualKey struct {
	proto  uint8 // 0: every protocol (FET's); protoUDP: UDP only (QUIC's)
	client netip.Addr
	server netip.AddrPort
}

type flow struct {
	decided     bool
	blocked     bool
	first       FirstFlight
	buf         []byte
	nextSeq     uint32
	seqKnown    bool
	serverBytes int
	lastSeen    time.Time
	fet         bool          // fet.Judge's verdict on the first data packet
	crypto      *cryptoStream // QUICReassemble: the ClientHello's CRYPTO data so far (at most 16 KiB of it)
	datagrams   int           // QUICReassemble: datagrams read so far
}

type probeJob struct {
	server netip.AddrPort
	first  FirstFlight
}

// Bounds of the censor's state.
const (
	maxFlows = 1 << 16
	// maxReassembled bounds the datagrams QUICReassemble reads per flow; maxReassembling the flows it reassembles
	// at once.
	maxReassembled  = 4
	maxReassembling = 1024
	// maxEvicted bounds the evicted blocked flows remembered; blockedFlowMemory is how long one is remembered (a lab
	// parameter: a blocked flow that has been silent this long is taken to be gone).
	maxEvicted        = 1 << 14
	blockedFlowMemory = 10 * time.Minute
	maxEvents         = 1 << 12
	flowIdle          = 2 * time.Minute
	probeQueue        = 256
)

// NewCensor returns a running censor; Close stops its prober.
func NewCensor(rules Rules) *Censor {
	if rules.Action == Pass {
		rules.Action = Drop
	}
	if rules.ReprobeAfter == 0 {
		rules.ReprobeAfter = 10 * time.Minute
	}
	if rules.BlockFor == 0 {
		rules.BlockFor = time.Hour
	}
	if rules.FETResidual == 0 {
		rules.FETResidual = 180 * time.Second
	}
	now := rules.Now
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Censor{rules: rules, now: now, rng: rand.New(rand.NewPCG(rules.Seed, 0x9e3779b97f4a7c15)),
		flows: map[flowKey]*flow{}, blocked: map[netip.AddrPort]time.Time{}, residual: map[residualKey]time.Time{},
		evicted: map[flowKey]time.Time{},
		exempt:  map[netip.AddrPort]bool{}, probed: map[netip.AddrPort]time.Time{},
		ctx: ctx, cancel: cancel, jobs: make(chan probeJob, probeQueue)}
	if rules.Prober != nil {
		c.wg.Go(c.probeLoop)
	}
	return c
}

// Close stops the prober and waits for it.
func (c *Censor) Close() {
	c.cancel()
	c.wg.Wait()
}

// Events returns the censor's actions so far.
func (c *Censor) Events() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.events)
}

// Blocked reports whether server is blocked for every client at now.
func (c *Censor) Blocked(server netip.AddrPort, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return now.Before(c.blocked[server])
}

// Packet judges one packet; up says it travels client → server. It is safe for concurrent use.
func (c *Censor) Packet(pkt []byte, up bool, now time.Time) Verdict {
	s, ok := parse(pkt)
	if !ok || s.fragmented {
		return Pass
	}
	key := s.key(up)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.exempt[key.client] {
		return Pass
	}
	if now.Before(c.blocked[key.server]) || now.Before(c.residual[residualKey{0, key.client.Addr(), key.server}]) ||
		now.Before(c.residual[residualKey{s.proto, key.client.Addr(), key.server}]) {
		return c.action(s)
	}
	if until, ok := c.evicted[key]; ok {
		if now.Before(until) {
			c.evicted[key] = now.Add(blockedFlowMemory) // still in use: still remembered
			return c.action(s)
		}
		delete(c.evicted, key)
	}
	f := c.flows[key]
	if f != nil && s.proto == protoUDP && c.rules.QUICFlowIdle > 0 && !f.blocked && now.Sub(f.lastSeen) > c.rules.QUICFlowIdle {
		// The censor forgot the flow (Zohaib et al.: 60 s): what comes next is a new flow, judged on its next
		// datagram from the client. Reset in place: the flow keeps its place in the eviction ring.
		if f.crypto != nil {
			c.reassembling--
		}
		*f = flow{}
		c.exemptPort(f, key)
		if !up {
			f.lastSeen = now
			return Pass
		}
	}
	if f == nil {
		if !up {
			return Pass
		}
		c.track(key, now)
		f = &flow{}
		c.flows[key] = f
		c.exemptPort(f, key)
		if s.proto == protoTCP && s.flags&tcpSYN == 0 {
			// The censor missed the flow's start (it began before the censor, or was evicted): it passes it
			// unjudged, as a DPI box that never saw the first flight.
			f.decided = true
		}
	}
	f.lastSeen = now
	if f.blocked {
		return c.action(s)
	}
	if !up {
		if s.proto == protoTCP && c.rules.ByteBudget > 0 {
			f.serverBytes += len(s.payload)
			if f.serverBytes > c.rules.ByteBudget {
				f.blocked = true
				c.event(now, "byte-budget", key.server, f.first.SNI, "")
				return c.action(s)
			}
		}
		return Pass
	}
	if f.decided {
		return Pass
	}
	switch s.proto {
	case protoTCP:
		if s.flags&tcpSYN != 0 {
			f.nextSeq, f.seqKnown = s.seq+1, true
			return Pass
		}
		if len(s.payload) == 0 {
			return Pass
		}
		if f.seqKnown && s.seq != f.nextSeq {
			return Pass // only in-order bytes are read (no reassembly of reordered segments)
		}
		f.nextSeq, f.seqKnown = s.seq+uint32(len(s.payload)), true
		if len(f.buf) == 0 {
			f.fet = fet.Judge(fet.TCP, s.payload).Flagged
		}
		f.buf = append(f.buf, s.payload[:min(len(s.payload), maxFirstFlight-len(f.buf))]...)
		f.first = classifyTCP(f.buf)
		f.first.FullyEncrypted = f.fet
		if f.first.Kind == Undecided {
			return Pass
		}
	case protoUDP:
		if len(s.payload) == 0 {
			return Pass
		}
		if c.rules.QUICReassemble && c.reassemble(f, s.payload) {
			return Pass // the ClientHello continues: read on
		}
		if !c.rules.QUICReassemble {
			f.first = classifyUDP(append([]byte(nil), s.payload...))
		}
	}
	f.decided = true
	f.buf = nil
	if rule, reason := c.judge(key, f.first, now); rule != "" {
		f.blocked = true
		c.event(now, rule, key.server, f.first.SNI, reason)
		return c.action(s)
	}
	c.maybeProbe(key.server, f.first, now)
	return Pass
}

// exemptPort decides, unread, a new UDP flow whose client port is at most its server port, under QUICPortExempt
// (Zohaib et al.: such flows are not inspected).
func (c *Censor) exemptPort(f *flow, key flowKey) {
	if key.proto == protoUDP && c.rules.QUICPortExempt && key.client.Port() <= key.server.Port() {
		f.decided = true
	}
}

// judge applies the passive rules to a decided first flight and names the rule that blocks it, or "".
func (c *Censor) judge(key flowKey, first FirstFlight, now time.Time) (rule, reason string) {
	r := &c.rules
	if r.Whitelist && (r.WhitelistPorts == nil || slices.Contains(r.WhitelistPorts, key.server.Port())) {
		allowed := first.Kind == TLS || first.Kind == HTTP || first.Kind == DNS || (r.WhitelistQUIC && first.Kind == QUIC)
		if !allowed {
			return "protocol-whitelist", first.Kind.String()
		}
	}
	if r.SNIAllow != nil && (first.Kind == TLS || first.Kind == QUIC) {
		if !nameMatches(first.SNI, r.SNIAllow) {
			return "sni-allow-list", "not on the list"
		}
		if r.SNIResolve != nil && !slices.Contains(r.SNIResolve[strings.ToLower(first.SNI)], key.server.Addr()) {
			return "sni-allow-list", "the name does not resolve to the server"
		}
	}
	if r.QUICBlock && first.Kind == QUIC && (r.QUICBlockSNI == nil || nameMatches(first.SNI, r.QUICBlockSNI)) {
		if r.QUICResidual > 0 {
			c.residual[residualKey{protoUDP, key.client.Addr(), key.server}] = now.Add(r.QUICResidual)
		}
		return "quic-initial", ""
	}
	if r.FET && key.proto == protoTCP && first.FullyEncrypted && (r.FETRate == 0 || c.rng.Float64() < r.FETRate) {
		c.residual[residualKey{0, key.client.Addr(), key.server}] = now.Add(r.FETResidual)
		return "fully-encrypted", ""
	}
	return "", ""
}

func nameMatches(name string, list []string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return false
	}
	for _, entry := range list {
		entry = strings.ToLower(entry)
		if name == entry || (strings.HasPrefix(entry, ".") && strings.HasSuffix(name, entry)) {
			return true
		}
	}
	return false
}

func (c *Censor) maybeProbe(server netip.AddrPort, first FirstFlight, now time.Time) {
	r := &c.rules
	if r.Prober == nil || (r.ProbeWhen != nil && !r.ProbeWhen(first)) {
		return
	}
	if last, ok := c.probed[server]; ok && now.Sub(last) < r.ReprobeAfter {
		return
	}
	select {
	case c.jobs <- probeJob{server: server, first: first}:
		c.probed[server] = now
	default: // the queue is full: this flow goes unprobed, as a loaded prober's would
	}
}

func (c *Censor) probeLoop() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case job := <-c.jobs:
			if c.rules.ProbeDelay > 0 {
				select {
				case <-time.After(c.rules.ProbeDelay):
				case <-c.ctx.Done():
					return
				}
			}
			block, reason := c.rules.Prober.Probe(c.ctx, job.server, job.first, c.exemptEndpoint)
			now := c.now()
			c.mu.Lock()
			if block {
				c.blocked[job.server] = now.Add(c.rules.BlockFor)
				c.event(now, "probe-then-block", job.server, job.first.SNI, reason)
			} else {
				c.event(now, "probed", job.server, job.first.SNI, reason)
			}
			c.mu.Unlock()
		}
	}
}

func (c *Censor) exemptEndpoint(local netip.AddrPort) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.exempt) < maxFlows {
		c.exempt[local] = true
	}
}

// track records key as the newest flow; at maxFlows the oldest-inserted flow is forgotten (O(1)). It also sweeps
// the time-keyed maps (blocks, residual blocks, probe times) of expired entries, amortised: a sweep runs when their
// total doubles past the size the last sweep left.
func (c *Censor) track(key flowKey, now time.Time) {
	if len(c.order) < maxFlows {
		c.order = append(c.order, key)
	} else {
		old := c.order[c.head]
		if f := c.flows[old]; f != nil && f.blocked {
			c.rememberBlocked(old, now)
		} else if f != nil && f.crypto != nil {
			c.reassembling--
		}
		delete(c.flows, old)
		c.order[c.head] = key
		c.head = (c.head + 1) % maxFlows
	}
	if total := len(c.blocked) + len(c.residual) + len(c.probed) + len(c.evicted); total >= max(c.sweepAt, 1024) {
		for k, until := range c.blocked {
			if !now.Before(until) {
				delete(c.blocked, k)
			}
		}
		for k, until := range c.residual {
			if !now.Before(until) {
				delete(c.residual, k)
			}
		}
		for k, at := range c.probed {
			if now.Sub(at) >= c.rules.ReprobeAfter {
				delete(c.probed, k)
			}
		}
		for k, until := range c.evicted {
			if !now.Before(until) {
				delete(c.evicted, k)
			}
		}
		c.sweepAt = 2 * (len(c.blocked) + len(c.residual) + len(c.probed) + len(c.evicted))
	}
}

// rememberBlocked keeps a blocked flow the ring is about to forget. At maxEvicted, expired entries go first; if
// none has expired, an arbitrary one is forgotten (doc.go, Limits).
func (c *Censor) rememberBlocked(key flowKey, now time.Time) {
	if len(c.evicted) >= maxEvicted {
		// One arbitrary entry goes (O(1)); expired ones go in track's amortised sweep.
		for k := range c.evicted {
			delete(c.evicted, k)
			break
		}
	}
	c.evicted[key] = now.Add(blockedFlowMemory)
}

// reassemble reads one more datagram of a UDP flow under QUICReassemble and sets f.first. It reports whether the
// flow's ClientHello continues and more datagrams should be read: only the CRYPTO data of datagrams that decrypt as
// client Initials is kept (at most 16 KiB per flow, at most maxReassembling flows at once; beyond that a flow is
// judged on its first datagram, as the GFW model judges every flow).
func (c *Censor) reassemble(f *flow, datagram []byte) bool {
	f.datagrams++
	if f.crypto == nil {
		f.first = classifyUDP(append([]byte(nil), datagram...))
		if !f.first.HelloSplit || c.reassembling >= maxReassembling {
			return false
		}
		f.crypto = &cryptoStream{}
		c.reassembling++
	}
	if plain, err := initialPlaintext(datagram); err == nil && f.crypto.add(plain) == nil {
		if hello, err := f.crypto.hello(); err == nil {
			f.first.SNI, f.first.ALPN, f.first.HelloSplit = mirage.ServerName(hello), mirage.ALPN(hello), false
		}
	}
	if f.first.HelloSplit && f.datagrams < maxReassembled {
		return true
	}
	f.crypto = nil
	c.reassembling--
	return false
}

func (c *Censor) action(s segment) Verdict {
	if c.rules.Action == Reset && s.proto == protoTCP && s.flags&tcpRST == 0 {
		return Reset
	}
	return Drop
}

func (c *Censor) event(at time.Time, rule string, server netip.AddrPort, sni, reason string) {
	if len(c.events) < maxEvents {
		c.events = append(c.events, Event{At: at, Rule: rule, Server: server, SNI: sni, Reason: reason})
	}
}

// Filter returns the censor as a fieldlab/speed bridge Filter (Bridge.SetFilter): the same signature, so the cell
// installs it without this package importing the bridge. It never blocks: Packet takes the censor's lock for a
// bounded amount of work, and probes run on the censor's own goroutine. Packet copies whatever it keeps, as the
// bridge reuses pkt.
func (c *Censor) Filter() func(pkt []byte, up bool, now time.Time) (drop, reset bool) {
	return func(pkt []byte, up bool, now time.Time) (bool, bool) {
		switch c.Packet(pkt, up, now) {
		case Drop:
			return true, false
		case Reset:
			return true, true
		}
		return false, false
	}
}
