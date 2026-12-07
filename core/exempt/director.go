package exempt

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

const (
	outQueueSize        = 1024
	maxPendingQueries   = 64
	exemptLookupTimeout = 4500 * time.Millisecond
	natUDPIdle          = 15 * time.Second
	natTCPIdle          = 60 * time.Second
	natTCPClosing       = 10 * time.Second
	maxNATEntries       = 1024
	degradeAfter        = 5
	degradeFor          = 60 * time.Second
)

// Config describes one tunnel session.
type Config struct {
	// Resolver is the synthetic address in ResolverPrefix the system is told to use for DNS.
	Resolver netip.Addr
	// Upstream lists the profile's DNS servers. Forwarded (non-exempt) queries go to the first IPv4 one through the
	// tunnel; all of them may be asked directly for exempt names when the system resolver cannot help.
	Upstream []netip.Addr
	// ServerHosts are the VPN servers' host names; no rule may cover them.
	ServerHosts []string
	// TunnelIPv4 and TunnelIPv6 report which families the engine carries; packets of another family are dropped.
	TunnelIPv4, TunnelIPv6 bool
	// MTU of the system-facing interface.
	MTU int
	// DialFirst makes the direct relay answer a device's SYN only once the direct dial succeeded (D17-A2b, 实验性).
	DialFirst bool
}

// Sink is where non-exempt packets go: the attached engine.
type Sink struct {
	// Write takes the device's packets and applies the engine's packet policy.
	Write func(packets [][]byte) error
	// WriteForwardedDNS takes forwarded DNS queries: the engine's policy without its block on plain DNS, which
	// exists for apps that bypass the system resolver.
	WriteForwardedDNS func(packets [][]byte) error
}

// Tap receives what capture needs. Its methods must return quickly and never block.
type Tap interface {
	// Query sees every system DNS query that reaches the resolver.
	Query(name string, qtype uint16)
	// Outbound sees every packet that goes to the engine (also while none is attached).
	Outbound(packet []byte)
}

// Stats are counters only; they never carry a name or an address.
type Stats struct {
	Rules          int   `json:"rules"`
	Mappings       int   `json:"mappings"`
	ExemptAnswers  int64 `json:"exemptAnswers"`
	Forwarded      int64 `json:"forwarded"`
	DirectFlows    int64 `json:"directFlows"`
	DialFailures   int64 `json:"dialFailures"`
	GuardResets    int64 `json:"guardResets"`
	Degraded       bool  `json:"degraded"`
	ResolverLoops  int64 `json:"resolverLoops"`
	DroppedQueries int64 `json:"droppedQueries"`
}

var errClosed = errors.New("exemptions closed")

// Director classifies the device's packets: DNS for the synthetic resolver, flows to pool addresses (direct), and
// everything else (the engine, or a drop while none is attached).
type Director struct {
	cfg       Config
	upstream4 netip.Addr
	hint      func() netpath.Hint

	rules    atomic.Pointer[names.RuleSet]
	revision atomic.Int64
	// rulesMu orders SetRules and SetServers; given keeps the rules as last given, so SetServers re-checks them.
	rulesMu  sync.Mutex
	pushMu   sync.Mutex // orders UpdateServers
	given    []names.Rule
	servers  atomic.Pointer[serverSet]
	pool     *Pool
	resolver *resolver
	direct   *tunnel.Tunnel
	sink     atomic.Pointer[Sink]
	tap      atomic.Pointer[tapBox]
	filter   atomic.Pointer[filterBox]
	// upstream, when set, takes the non-exempt queries instead of the plain forward (DESIGN13 RS3, SetUpstream).
	upstream atomic.Pointer[func(packet []byte) bool]

	out     chan []byte
	pending chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool

	natMu sync.Mutex
	nat   map[natKey]natEntry

	exemptAnswers  atomic.Int64
	forwarded      atomic.Int64
	directFlows    atomic.Int64
	dialFailures   atomic.Int64
	consecutive    atomic.Int64
	guardResets    atomic.Int64
	droppedQueries atomic.Int64
	degradedUntil  atomic.Int64
	now            func() time.Time
}

type tapBox struct{ tap Tap }

// Filter is the privacy shield as the Director asks it (DESIGN13 C4 mechanism B and §5.1). A name the tracker
// catalogue lists is never exempt, whatever a rule covers; a query for a name the shield blocks gets the blocked
// answer (NOERROR, no records, a synthetic SOA) from the Director's own resolver.
type Filter interface {
	Blocked(name string) bool
	Listed(name string) bool
}

type filterBox struct{ f Filter }

type natKey struct {
	proto uint8
	port  uint16
}

type natEntry struct {
	expires time.Time
	closing bool
}

// DirectOptions are the options of the direct relay's packet pipeline (DialFirst: D17-A2b, off unless configured).
func (d *Director) DirectOptions() tunnel.Options {
	return tunnel.Options{MTU: uint32(max(d.cfg.MTU, 1280)), DialFirst: d.cfg.DialFirst}
}

// New starts a director. hint returns the current physical path; it may be nil.
func New(cfg Config, hint func() netpath.Hint) (*Director, error) {
	if !ResolverPrefix.Contains(cfg.Resolver) {
		return nil, errors.New("resolver address outside the reserved range")
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1280
	}
	if hint == nil {
		hint = func() netpath.Hint { return netpath.Hint{Available: true} }
	}
	var upstream4 netip.Addr
	var upstream []netip.Addr
	for _, server := range cfg.Upstream {
		server = server.Unmap()
		if !server.IsValid() {
			continue
		}
		upstream = append(upstream, server)
		if !upstream4.IsValid() && server.Is4() {
			upstream4 = server
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Director{
		cfg:       cfg,
		upstream4: upstream4,
		hint:      hint,
		pool:      NewPool(),
		resolver:  newResolver(upstream, hint),
		out:       make(chan []byte, outQueueSize),
		pending:   make(chan struct{}, maxPendingQueries),
		ctx:       ctx,
		cancel:    cancel,
		nat:       make(map[natKey]natEntry),
		now:       time.Now,
	}
	d.rules.Store(names.NewRuleSet(nil))
	direct, err := tunnel.OpenRelay(ctx, tunnel.Relay{OpenTCP: d.openTCP, OpenUDP: d.openUDP}, d.DirectOptions())
	if err != nil {
		cancel()
		return nil, err
	}
	d.direct = direct
	go d.pumpDirect()
	return d, nil
}

// Close ends every direct flow and stops the director.
func (d *Director) Close() {
	if !d.closed.CompareAndSwap(false, true) {
		return
	}
	d.cancel()
	_ = d.direct.Close()
	d.pool.Revoke(func(string) bool { return false })
}

// SetRules replaces the rules. Rules that fail names.Check are dropped. Mappings of names the new rules no longer
// cover are revoked at once and their direct flows reset. It returns the number of rules in effect.
func (d *Director) SetRules(rules []names.Rule, revision int64) int {
	d.rulesMu.Lock()
	defer d.rulesMu.Unlock()
	d.given = append(d.given[:0:0], rules...)
	return d.applyRules(rules, revision)
}

// serverSet is the running relay's own servers, added by the engine (Cuven Rome: the link's TLS name and entrance
// addresses, which the app never sees).
type serverSet struct {
	hosts []string
	addrs []netip.Addr
}

// SetServers adds the running relay's servers to Config.ServerHosts: no rule may cover hosts (the rules in effect are
// checked again), and no new direct flow goes to addrs. It replaces the previous call's servers. The director
// outlives engines, so it may come mid-session: live direct flows to addrs are closed promptly (one from the previous
// connection to a name that now resolves to an entrance); a flow dialed meanwhile checks again once tracked, though
// one that passed that check just before the change may send its first write before the sweep closes it. It takes no
// lock of its callers' (closing a flow only reaches the pool and the flow's own socket).
func (d *Director) SetServers(hosts []string, addrs []netip.Addr) {
	d.UpdateServers(func() ([]string, []netip.Addr, bool) { return hosts, addrs, true })
}

// UpdateServers is SetServers with the servers read by read, under the director's own lock: callers that share the
// director (one engine after another) are ordered here, and read can tell an engine that is no longer attached to
// skip (false), so its late update never replaces the next engine's.
func (d *Director) UpdateServers(read func() (hosts []string, addrs []netip.Addr, ok bool)) {
	d.pushMu.Lock()
	defer d.pushMu.Unlock()
	hosts, addrs, ok := read()
	if !ok {
		return
	}
	set := &serverSet{hosts: append([]string(nil), hosts...)}
	for _, a := range addrs {
		set.addrs = append(set.addrs, a.Unmap())
	}
	d.rulesMu.Lock()
	d.servers.Store(set)
	d.applyRules(d.given, d.revision.Load())
	d.rulesMu.Unlock()
	if len(set.addrs) > 0 {
		d.pool.CloseFlows(func(conn io.Closer) bool {
			r, ok := conn.(interface{ realAddr() netip.Addr })
			return ok && d.isServer(r.realAddr())
		})
	}
}

// serverHosts is Config.ServerHosts plus SetServers' hosts.
func (d *Director) serverHosts() []string {
	set := d.servers.Load()
	if set == nil || len(set.hosts) == 0 {
		return d.cfg.ServerHosts
	}
	return append(append([]string(nil), d.cfg.ServerHosts...), set.hosts...)
}

// isServer reports whether addr is one of SetServers' addresses.
func (d *Director) isServer(addr netip.Addr) bool {
	set := d.servers.Load()
	return set != nil && slices.Contains(set.addrs, addr.Unmap())
}

func (d *Director) applyRules(rules []names.Rule, revision int64) int {
	servers := d.serverHosts()
	valid := make([]names.Rule, 0, len(rules))
	for _, rule := range rules {
		name, _, code := names.Normalize(rule.Domain)
		if code != names.OK || names.Check(name, rule.Exact, servers) != names.OK {
			continue
		}
		valid = append(valid, names.Rule{Domain: name, Exact: rule.Exact})
		if len(valid) == names.MaxRules {
			break
		}
	}
	set := names.NewRuleSet(valid)
	d.rules.Store(set)
	d.revision.Store(revision)
	d.pool.Revoke(set.Match)
	return set.Len()
}

// Revision is the revision of the rules in effect.
func (d *Director) Revision() int64 { return d.revision.Load() }

// HasRules reports whether any rule is in effect.
func (d *Director) HasRules() bool { return d.rules.Load().Len() > 0 }

func (d *Director) match(name string) bool {
	if box := d.filter.Load(); box != nil && box.f.Listed(name) {
		return false
	}
	return d.rules.Load().Match(name)
}

// SetFilter attaches the shield (nil detaches it).
func (d *Director) SetFilter(f Filter) {
	if f == nil {
		d.filter.Store(nil)
		return
	}
	d.filter.Store(&filterBox{f})
}

// Matches reports whether a rule in effect covers name (normalized).
func (d *Director) Matches(name string) bool { return d.match(name) }

// Attach sets the engine that carries non-exempt packets; nil detaches it (reconnecting, fail-closed).
func (d *Director) Attach(sink *Sink) {
	d.sink.Store(sink)
	if sink == nil {
		d.natMu.Lock()
		clear(d.nat)
		d.natMu.Unlock()
	}
}

// SetTap installs or removes (nil) the capture tap.
func (d *Director) SetTap(tap Tap) {
	if tap == nil {
		d.tap.Store(nil)
		return
	}
	d.tap.Store(&tapBox{tap: tap})
}

func (d *Director) currentTap() Tap {
	if box := d.tap.Load(); box != nil {
		return box.tap
	}
	return nil
}

// Stats returns the counters.
func (d *Director) Stats() Stats {
	return Stats{
		Rules:          d.rules.Load().Len(),
		Mappings:       d.pool.Len(),
		ExemptAnswers:  d.exemptAnswers.Load(),
		Forwarded:      d.forwarded.Load(),
		DirectFlows:    d.directFlows.Load(),
		DialFailures:   d.dialFailures.Load(),
		GuardResets:    d.guardResets.Load(),
		Degraded:       d.degraded(),
		ResolverLoops:  d.resolver.loops.Load(),
		DroppedQueries: d.droppedQueries.Load(),
	}
}

func (d *Director) degraded() bool { return d.now().UnixNano() < d.degradedUntil.Load() }

// WritePackets classifies the device's packets. Packets for the engine are handed over in one call; the rest are
// answered or relayed here. It never returns an engine error for packets it handled itself.
func (d *Director) WritePackets(packets [][]byte) error {
	if d.closed.Load() {
		return errClosed
	}
	sink := d.sink.Load()
	tap := d.currentTap()
	engine := make([][]byte, 0, len(packets))
	var forwardedDNS [][]byte
	for _, packet := range packets {
		p, ok := parseIPv4(packet)
		if ok && p.dst == d.cfg.Resolver {
			if forward := d.resolverPacket(p, tap); forward != nil {
				if sink != nil {
					forwardedDNS = append(forwardedDNS, forward)
				} else {
					d.droppedQueries.Add(1)
				}
			}
			continue
		}
		if ok && PoolPrefix.Contains(p.dst) {
			d.poolPacket(p)
			continue
		}
		if !d.familyAllowed(packet) {
			continue
		}
		if tap != nil {
			tap.Outbound(packet)
		}
		engine = append(engine, packet)
	}
	if sink == nil {
		return nil
	}
	if len(forwardedDNS) > 0 {
		if err := sink.WriteForwardedDNS(forwardedDNS); err != nil {
			return err
		}
	}
	if len(engine) > 0 {
		return sink.Write(engine)
	}
	return nil
}

func (d *Director) familyAllowed(packet []byte) bool {
	if len(packet) == 0 {
		return false
	}
	switch packet[0] >> 4 {
	case 4:
		return d.cfg.TunnelIPv4
	case 6:
		return d.cfg.TunnelIPv6
	default:
		return false
	}
}

// resolverPacket handles a packet for the synthetic resolver. It returns a copy rewritten for the upstream server
// when the packet must be forwarded through the tunnel, and nil otherwise.
func (d *Director) resolverPacket(p ipv4Packet, tap Tap) []byte {
	if p.dstPort != 53 || (p.proto != protoUDP && p.proto != protoTCP) {
		return nil
	}
	if p.proto == protoTCP {
		return d.forward(p)
	}
	query, ok := parseQuery(p.payload)
	if !ok {
		return d.forward(p)
	}
	if tap != nil {
		tap.Query(query.name, uint16(query.question.Type))
	}
	if query.question.Type == dnsmessage.TypePTR {
		if addr, isPool := poolPTR(query.name); isPool {
			name, found := d.pool.NameOf(addr)
			if found {
				d.answer(p, query, dnsmessage.RCodeSuccess, netip.Addr{}, name, false)
			} else {
				d.answer(p, query, dnsmessage.RCodeNameError, netip.Addr{}, "", true)
			}
			return nil
		}
	}
	if box := d.filter.Load(); box != nil && box.f.Blocked(query.name) {
		d.answer(p, query, dnsmessage.RCodeSuccess, netip.Addr{}, "", true)
		return nil
	}
	if !d.match(query.name) || d.degraded() {
		return d.forward(p)
	}
	if d.resolver.systemInFlight(query.name) {
		// Our own system lookup came back through the tunnel's DNS: answer it with real addresses from upstream.
		d.resolver.noteLoop()
		return d.forward(p)
	}
	switch {
	case suppressedType(query.question.Type):
		d.answer(p, query, dnsmessage.RCodeSuccess, netip.Addr{}, "", true)
		return nil
	case query.question.Type != dnsmessage.TypeA:
		return d.forward(p)
	}
	if addr, fresh, ok := d.pool.Get(query.name); ok {
		d.exemptAnswers.Add(1)
		d.answer(p, query, dnsmessage.RCodeSuccess, addr, "", false)
		if !fresh {
			d.refresh(query.name)
		}
		return nil
	}
	select {
	case d.pending <- struct{}{}:
	default:
		d.droppedQueries.Add(1)
		return nil
	}
	saved := append([]byte(nil), p.raw...)
	go func() {
		defer func() { <-d.pending }()
		d.resolveAndAnswer(saved, query)
	}()
	return nil
}

func (d *Director) resolveAndAnswer(raw []byte, query dnsQuery) {
	p, ok := parseIPv4(raw)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(d.ctx, exemptLookupTimeout)
	addrs, ttl, err := d.resolver.resolve(ctx, query.name)
	cancel()
	switch {
	case err == nil:
		addr, assigned := d.pool.Assign(query.name, addrs, ttl)
		if !assigned {
			d.answer(p, query, dnsmessage.RCodeServerFailure, netip.Addr{}, "", false)
			return
		}
		d.exemptAnswers.Add(1)
		d.answer(p, query, dnsmessage.RCodeSuccess, addr, "", false)
	case errors.Is(err, errNXDomain):
		d.answer(p, query, dnsmessage.RCodeNameError, netip.Addr{}, "", true)
	case errors.Is(err, errNoAnswer):
		// Only local or reserved addresses: not exempt for this answer (DNS-rebinding guard). Ask upstream.
		if sink := d.sink.Load(); sink != nil {
			if forward := d.forward(p); forward != nil {
				_ = sink.WriteForwardedDNS([][]byte{forward})
			}
		} else {
			d.droppedQueries.Add(1)
		}
	default:
		if d.ctx.Err() == nil {
			d.answer(p, query, dnsmessage.RCodeServerFailure, netip.Addr{}, "", false)
		}
	}
}

// refresh renews name's real addresses in the background; the stale ones keep serving meanwhile.
func (d *Director) refresh(name string) {
	select {
	case d.pending <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-d.pending }()
		ctx, cancel := context.WithTimeout(d.ctx, exemptLookupTimeout)
		defer cancel()
		if addrs, ttl, err := d.resolver.resolve(ctx, name); err == nil {
			d.pool.Assign(name, addrs, ttl)
		}
	}()
}

// answer sends a reply from the resolver to the query's sender.
func (d *Director) answer(p ipv4Packet, query dnsQuery, rcode dnsmessage.RCode, addr netip.Addr, ptr string, nodata bool) {
	message, err := query.reply(rcode, addr, ptr, nodata)
	if err != nil {
		return
	}
	d.emit(buildUDP(netip.AddrPortFrom(d.cfg.Resolver, 53), netip.AddrPortFrom(p.src, p.srcPort), message))
}

// SetUpstream hands every query the resolver would forward in plain (UDP and TCP) to take instead, which answers
// it toward the device from the resolver's address (DESIGN13 RS3: core DoH inside the tunnel). take reports whether
// it took the packet; nil restores the plain forward.
func (d *Director) SetUpstream(take func(packet []byte) bool) {
	if take == nil {
		d.upstream.Store(nil)
		return
	}
	d.upstream.Store(&take)
}

// forward returns a copy of p addressed to the upstream server, and records the translation so the reply can be
// rewritten back. It returns nil when there is no IPv4 upstream server, or when SetUpstream's taker took p.
func (d *Director) forward(p ipv4Packet) []byte {
	if take := d.upstream.Load(); take != nil && (*take)(p.raw) {
		return nil
	}
	if !d.upstream4.IsValid() {
		return nil
	}
	now := d.now()
	key := natKey{proto: p.proto, port: p.srcPort}
	d.natMu.Lock()
	entry := d.nat[key]
	idle := natUDPIdle
	if p.proto == protoTCP {
		idle = natTCPIdle
		if p.tcpFlags()&(tcpFIN|tcpRST) != 0 {
			entry.closing = true
		}
		if entry.closing {
			idle = natTCPClosing
		}
	}
	entry.expires = now.Add(idle)
	if len(d.nat) >= maxNATEntries {
		for k, e := range d.nat {
			if now.After(e.expires) {
				delete(d.nat, k)
			}
		}
	}
	if len(d.nat) < maxNATEntries {
		d.nat[key] = entry
	}
	d.natMu.Unlock()
	d.forwarded.Add(1)
	packet := append([]byte(nil), p.raw...)
	rewriteAddresses(packet, netip.Addr{}, d.upstream4)
	return packet
}

// RewriteInbound rewrites, in place, a reply of the upstream server to a forwarded query so it comes from the
// synthetic resolver. The engine calls it for every packet it delivers to the device.
func (d *Director) RewriteInbound(packet []byte) {
	if !d.upstream4.IsValid() || len(packet) < 20 || packet[0]>>4 != 4 {
		return
	}
	if netip.AddrFrom4([4]byte(packet[12:16])) != d.upstream4 {
		return
	}
	p, ok := parseIPv4(packet)
	if !ok || p.srcPort != 53 || (p.proto != protoUDP && p.proto != protoTCP) {
		return
	}
	key := natKey{proto: p.proto, port: p.dstPort}
	now := d.now()
	d.natMu.Lock()
	entry, found := d.nat[key]
	if found && now.After(entry.expires) {
		delete(d.nat, key)
		found = false
	}
	if found && p.proto == protoTCP {
		if p.tcpFlags()&(tcpFIN|tcpRST) != 0 {
			entry.closing = true
		}
		idle := natTCPIdle
		if entry.closing {
			idle = natTCPClosing
		}
		entry.expires = now.Add(idle)
		d.nat[key] = entry
	}
	d.natMu.Unlock()
	if found {
		rewriteAddresses(packet, d.cfg.Resolver, netip.Addr{})
	}
}

// poolPacket handles a packet for a pool address.
func (d *Director) poolPacket(p ipv4Packet) {
	switch p.proto {
	case protoTCP:
		if p.dstPort == 53 || p.dstPort == 853 {
			return
		}
	case protoUDP:
		switch {
		case p.dstPort == 443:
			// QUIC is not guarded yet: refuse it so the app falls back to TCP, where the guard checks the name.
			d.emit(buildPortUnreachable(p))
			return
		case p.dstPort == 53 || p.dstPort == 853 || p.dstPort == 3478 || p.dstPort == 5349 || isSTUN(p.payload):
			return
		}
	default:
		return
	}
	if _, _, _, ok := d.pool.Lookup(p.dst); !ok {
		if p.proto == protoUDP {
			return
		}
		// TCP to an unmapped address is answered with a reset by the stack after its handshake fails to open.
	}
	_ = d.direct.WritePacket(append([]byte(nil), p.raw...))
}

func (d *Director) emit(packet []byte) {
	select {
	case d.out <- packet:
	default:
	}
}

func (d *Director) pumpDirect() {
	for {
		packet, err := d.direct.ReadPacket(d.ctx)
		if err != nil {
			return
		}
		d.emit(packet)
	}
}

// ReadPacket blocks until a packet for the device is ready: DNS answers and the direct flows' packets.
func (d *Director) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-d.out:
		return packet, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.ctx.Done():
		return nil, errClosed
	}
}

// TryReadPacket returns a ready packet or nil.
func (d *Director) TryReadPacket() []byte {
	select {
	case packet := <-d.out:
		return packet
	default:
		return nil
	}
}

func (d *Director) noteDial(ok bool) {
	if ok {
		d.consecutive.Store(0)
		return
	}
	d.dialFailures.Add(1)
	if d.consecutive.Add(1) >= degradeAfter {
		d.consecutive.Store(0)
		d.degradedUntil.Store(d.now().Add(degradeFor).UnixNano())
	}
}
