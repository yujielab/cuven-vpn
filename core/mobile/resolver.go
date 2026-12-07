package mobile

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/doh"
	"github.com/yujielab/cuven-vpn/core/exempt"
	"github.com/yujielab/cuven-vpn/core/resolver"
	"github.com/yujielab/cuven-vpn/core/shield"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// Resolver is the core's encrypted resolver for one tunnel session (DESIGN13 §3.4, C4 核内加密解析): the DNS queries
// the system sends to the resolver's addresses are answered on the device for blocked and local names, and otherwise
// asked over DNS-over-HTTPS at the profile's provider, through the core's own client stack inside the tunnel. Neither
// the network nor the relay reads a name.
//
// Stages (the extension picks one per connection, from the mode and the release's gates):
//
//   - "shadow" (RS1, 实验性, 标准 only): the system's DNS is unchanged; each plain query is also asked over DoH and
//     the answers compared by RCODE and type presence. Nothing is answered or changed.
//   - "serve" (RS2 标准, RS3 例外网络, RS4 智能模式, RS5 高安全模式): the system's DNS servers are r4/r6 and the
//     resolver answers them. In 标准 a failed DoH query falls back to the profile's plain server inside the tunnel
//     (never weaker than today, reported); in the strict modes nothing is ever sent in plain and a failed query gets
//     no answer.
//
// Fail closed (I7): the extension calls Engine.SetResolverAddresses(r4, r6) on every engine before Start whenever the
// DNS settings name r4/r6, so the engine drops packets to them even with no resolver attached; a resolver fault drops
// them too, reports "fault" in StatsJSON, and the extension then restores today's DNS settings at the next
// connection. Nothing here logs, stores or reports a name or an address.
type Resolver struct {
	cfg    resolverConfig
	stage  string
	stack  *tunnel.Client
	doh    *doh.Client
	plain  *doh.Plain
	res    *resolver.Resolver // serve stage
	shadow *resolver.Shadow   // shadow stage
	// budget is the answer bytes in flight shared by every DoH client of this resolver.
	budget *doh.Budget
	// spread are the further DoH clients of 分散解析.
	spread []*doh.Client
	// race are 快速解析's further DoH clients asked in parallel with the profile's provider.
	race []*doh.Client
	// steering is C8's decision when the switch is on.
	steering *resolver.Steering
	// discovered is the DoH client RFC 9462 discovery verified; discovering is set once discovery started.
	discovered  atomic.Pointer[doh.Client]
	discovering atomic.Bool
	// discoverDone is closed when discovery has finished, upgraded or not (tests wait on it).
	discoverDone chan struct{}

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	engine *Engine
	bypass *Bypass
	closed atomic.Bool
}

// resolverConfig is NewResolver's JSON. Addresses are literals; there is no name to look up.
type resolverConfig struct {
	// Stage is "shadow" or "serve".
	Stage string `json:"stage"`
	// Mode is "standard" (标准), "smart" (智能模式) or "high" (高安全模式).
	Mode string `json:"mode"`
	// DoH is the provider's DoH URL; Bootstrap its fixed addresses (the preset's).
	DoH       string   `json:"doh"`
	Bootstrap []string `json:"bootstrap"`
	// Plain is the profile's plain DNS server: 标准's fallback, and the upstream of a custom server without DoH.
	Plain string `json:"plain"`
	// R4 and R6 are the resolver's addresses in the system's DNS settings (serve stage).
	R4 string `json:"r4"`
	R6 string `json:"r6"`
	// Exempt is the exemption resolver's address when 例外网络 is on (RS3).
	Exempt string `json:"exempt"`
	// Local4 and Local6 are the device's tunnel addresses, the source of the client stack's packets.
	Local4 string `json:"local4"`
	Local6 string `json:"local6"`
	MTU    int    `json:"mtu"`
	// ProbeKey (base64, the mailbox key K) and ProbeZone enable the authenticated DNS path probe (C6) while serving.
	ProbeKey  string `json:"probeKey"`
	ProbeZone string `json:"probeZone"`
	// RebindBlock turns 局域网重绑定防护 from counting to blocking (实验性; 标准 with LAN allowed only).
	RebindBlock bool `json:"rebindBlock"`
	// NoCache turns off the resolver's answer cache (prefetch, serve-stale); it is on by default, and off in 高安全模式
	// (no name kept in memory beyond its query there).
	NoCache bool `json:"noCache"`
	// NoPrewarm stops the DoH connection being dialed on attach and after a network change (it then dials on the
	// first query, as before the Solomon push).
	NoPrewarm bool `json:"noPrewarm"`
	// Steer arms C8's decision (实验性 「让应用的 DNS 也经过拦截」); the shield's gate consults it.
	Steer bool `json:"steer"`
	// Spread lists further presets for 分散解析 (实验性; 标准 and 智能模式): with "doh", each registrable domain always
	// goes to the same one of them.
	Spread []spreadPreset `json:"spread"`
	// Accept enables C10 接收即丢弃 (实验性 per entry; 标准 and 智能模式): the shield may hand flagged plaintext uploads
	// to the resolver's terminator.
	Accept bool `json:"accept"`
	// Discover asks a custom plain server for a designated DoH resolver (RFC 9462, verified; 标准, no "doh").
	Discover bool `json:"discover"`
	// NoRace turns off the parallel race. Race lists further DoH presets raced against the profile's provider
	// (标准 and 智能模式, not with spread); absent, one more connection to the profile's own provider, so one stalled
	// connection never holds a query. RaceHedgeMs delays the further upstreams (absent: 0, at once).
	NoRace      bool           `json:"noRace"`
	Race        []spreadPreset `json:"race"`
	RaceHedgeMs *int           `json:"raceHedgeMs"`
	// NoSiblings turns off the A/AAAA sibling fetch (happy eyeballs; with the cache only).
	NoSiblings bool `json:"noSiblings"`
	// KeepConnections keeps the DoH connections across an engine swap (the old behaviour; a reconnect or a protocol
	// switch then holds the first query for the exchange timeout).
	KeepConnections bool `json:"keepConnections"`
	// ColdPlain (标准 only, off by default): while the DoH connection is cold (after connect or a switch), a query
	// also goes to the plain server inside the tunnel; the first good answer wins.
	ColdPlain bool `json:"coldPlain"`
}

// resolverRootCAs replaces the system's trust store for DoH in tests; nil (the system's) otherwise.
var resolverRootCAs *x509.CertPool

// spreadPreset is one more DoH provider for 分散解析.
type spreadPreset struct {
	DoH       string   `json:"doh"`
	Bootstrap []string `json:"bootstrap"`
}

// dohBudget is the answer bytes in flight across all of a resolver's DoH clients: a session holds at most half, and
// 分散解析's presets together at most half, so the profile's provider always keeps half. With it the resolver's
// steady memory is at most 0.53 MiB (1.00 MiB with three presets) and its bounded peak at most 1.62 MiB (2.10 MiB),
// worst of several runs, the device queue and the TCP terminator at 0.25 MiB each included. The peak counts against
// REGISTRY's 8.0 MiB peak line, not the 2.0 MiB DESIGN13 steady line: DESIGN13's parts summed at their bounds come to
// about 2.6-3.1 MiB, above 2.0 (handoff/dns.md §5).
const dohBudget = 512 << 10

var (
	errResolverConfig = errors.New("invalid resolver configuration")
	errResolverClosed = errors.New("resolver is closed")
)

func parseOptionalAddr(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	return a.Unmap(), nil
}

// NewResolver builds the resolver from configJSON (see resolverConfig). It refuses a configuration that could send
// a query in plain in a strict mode.
func NewResolver(configJSON string) (*Resolver, error) {
	quiet()
	var cfg resolverConfig
	if len(configJSON) > 8<<10 || json.Unmarshal([]byte(configJSON), &cfg) != nil {
		return nil, errResolverConfig
	}
	strict := cfg.Mode != "standard"
	if cfg.Mode != "standard" && cfg.Mode != "smart" && cfg.Mode != "high" {
		return nil, errResolverConfig
	}
	local4, err4 := parseOptionalAddr(cfg.Local4)
	local6, err6 := parseOptionalAddr(cfg.Local6)
	plain, errPlain := parseOptionalAddr(cfg.Plain)
	if err4 != nil || err6 != nil || errPlain != nil {
		return nil, errResolverConfig
	}
	var bootstrap []netip.Addr
	for _, s := range cfg.Bootstrap {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, errResolverConfig
		}
		bootstrap = append(bootstrap, a)
	}
	mtu := uint32(max(cfg.MTU, 0))
	r := &Resolver{cfg: cfg, stage: cfg.Stage, budget: doh.NewBudget(dohBudget), discoverDone: make(chan struct{})}
	var err error
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.stack, err = tunnel.NewClient(tunnel.ClientOptions{Local4: local4, Local6: local6, MTU: mtu, Output: r.output})
	if err != nil {
		return nil, errResolverConfig
	}
	fail := func() (*Resolver, error) {
		for _, c := range r.spread {
			c.Close()
		}
		for _, c := range r.race {
			c.Close()
		}
		r.stack.Close()
		return nil, errResolverConfig
	}
	if cfg.DoH != "" {
		if r.doh, err = doh.New(doh.Config{URL: cfg.DoH, Bootstrap: bootstrap, Stack: r.stack, RootCAs: resolverRootCAs, Budget: r.budget}); err != nil {
			return fail()
		}
	}
	if plain.IsValid() && !strict {
		if r.plain, err = doh.NewPlain(netip.AddrPortFrom(plain, 53), r.stack); err != nil {
			return fail()
		}
	}
	switch cfg.Stage {
	case "shadow":
		if strict || r.doh == nil || !plain.IsValid() {
			return fail()
		}
		r.shadow = resolver.NewShadow(r.doh, plain)
	case "serve":
		var addrs []netip.Addr
		for i, s := range []string{cfg.R4, cfg.R6, cfg.Exempt} {
			a, err := parseOptionalAddr(s)
			if err != nil || a.IsValid() && (i == 0 && !a.Is4() || i == 1 && !a.Is6() ||
				i == 2 && !exempt.ResolverPrefix.Contains(a)) {
				return fail()
			}
			if a.IsValid() {
				addrs = append(addrs, a)
			}
		}
		rc := resolver.Config{Addresses: addrs, Strict: strict, DisableCache: cfg.NoCache || cfg.Mode == "high"}
		if cfg.RebindBlock {
			if strict {
				return fail()
			}
			rc.Rebind = resolver.RebindBlock
		}
		if cfg.Steer {
			var own []string
			if r.doh != nil {
				own = append(own, r.doh.Endpoint().Host)
			}
			r.steering = resolver.NewSteering(true, own...)
			rc.Steering = r.steering
		}
		if cfg.Accept && cfg.Mode == "high" {
			return fail() // 高安全模式 keeps the reset, never a forged answer
		}
		if cfg.Discover && (strict || cfg.DoH != "" || r.plain == nil) {
			return fail()
		}
		if len(cfg.Spread) > 0 {
			if cfg.Mode == "high" || r.doh == nil || len(cfg.Spread) > 3 {
				return fail()
			}
			rc.Spread = []resolver.Upstream{r.doh}
			// The presets together hold at most half the budget, so the profile's provider keeps the other half
			// however many of them stall.
			presets := r.budget.Child(dohBudget / 2)
			for _, p := range cfg.Spread {
				var boot []netip.Addr
				for _, s := range p.Bootstrap {
					a, err := netip.ParseAddr(s)
					if err != nil {
						return fail()
					}
					boot = append(boot, a)
				}
				c, err := doh.New(doh.Config{URL: p.DoH, Bootstrap: boot, Stack: r.stack, RootCAs: resolverRootCAs, Budget: presets})
				if err != nil {
					return fail()
				}
				r.spread = append(r.spread, c)
				rc.Spread = append(rc.Spread, c)
				if r.steering != nil {
					r.steering.NeverRefuse(c.Endpoint().Host)
				}
			}
		}
		if cfg.ProbeKey != "" || cfg.ProbeZone != "" {
			key, err := base64.StdEncoding.DecodeString(cfg.ProbeKey)
			if err != nil {
				return fail()
			}
			rc.Probe, err = resolver.NewProbe(key, cfg.ProbeZone)
			clear(key)
			if err != nil {
				return fail()
			}
		}
		switch {
		case r.doh != nil:
			rc.Upstream, rc.Encrypted = r.doh, true
			if r.plain != nil {
				rc.Fallback = r.plain // 标准 only: strict modes never build a plain upstream
			}
		case r.plain != nil:
			rc.Upstream = r.plain // core-plain: a custom server without verified DoH, 标准 only
		default:
			return fail()
		}
		if !cfg.NoRace && r.doh != nil && len(cfg.Spread) == 0 {
			if v := cfg.RaceHedgeMs; v != nil {
				rc.RaceHedge = time.Duration(max(*v, 0)) * time.Millisecond
			}
			presets := cfg.Race
			if presets == nil {
				presets = []spreadPreset{{DoH: cfg.DoH, Bootstrap: cfg.Bootstrap}}
			} else if cfg.Mode == "high" || len(presets) > 3 {
				return fail() // other providers would see 高安全模式's names
			}
			budget := r.budget.Child(dohBudget / 2)
			for _, p := range presets {
				var boot []netip.Addr
				for _, s := range p.Bootstrap {
					a, err := netip.ParseAddr(s)
					if err != nil {
						return fail()
					}
					boot = append(boot, a)
				}
				c, err := doh.New(doh.Config{URL: p.DoH, Bootstrap: boot, Stack: r.stack, RootCAs: resolverRootCAs, Budget: budget})
				if err != nil {
					return fail()
				}
				r.race = append(r.race, c)
				rc.Race = append(rc.Race, c)
				if r.steering != nil {
					r.steering.NeverRefuse(c.Endpoint().Host)
				}
			}
		}
		rc.Siblings = !cfg.NoSiblings
		if cfg.ColdPlain {
			if strict {
				return fail() // strict modes never send plain DNS
			}
			rc.ColdPlain = true
		}
		if r.res, err = resolver.New(rc); err != nil {
			return fail()
		}
	default:
		return fail()
	}
	return r, nil
}

// output sends the client stack's packets into the attached engine's tunnel (writeCore: policy and connection
// tracking, no gates).
func (r *Resolver) output(packets [][]byte) error {
	r.mu.Lock()
	e := r.engine
	r.mu.Unlock()
	if e == nil {
		return errEngineInactive
	}
	return e.writeCore(packets)
}

// SetResolverAddresses names the resolver's addresses (r4 IPv4, r6 IPv6; either may be empty) before Start: the
// engine's packet policy then drops every packet to them, in every mode, whatever else happens (DESIGN13 I7). The
// extension calls it on every engine whenever the system's DNS settings name them.
func (e *Engine) SetResolverAddresses(r4, r6 string) error {
	quiet()
	a4, err4 := parseOptionalAddr(r4)
	a6, err6 := parseOptionalAddr(r6)
	if err4 != nil || err6 != nil || a4.IsValid() && !a4.Is4() || a6.IsValid() && !a6.Is6() {
		return errResolverConfig
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != engineIdle {
		return errEngineUsed
	}
	e.resolverAddrs = newResolverAddresses(a4, a6)
	return nil
}

// Attach puts the resolver on e's packet path: its addresses are intercepted, the client stack's replies diverted,
// and in the shadow stage plain queries observed. Attaching another engine detaches the previous one.
func (r *Resolver) Attach(e *Engine) {
	quiet()
	if r.closed.Load() {
		return
	}
	r.mu.Lock()
	old := r.engine
	r.engine = e
	r.mu.Unlock()
	if old != nil && old != e {
		r.retire(old)
	}
	if e != nil {
		composerOf(e).resolver.Store(r)
		if r.res != nil {
			// Also name the addresses on an engine not started yet (SetResolverAddresses remains the extension's
			// duty: it covers an engine the resolver never reaches).
			a4, _ := parseOptionalAddr(r.cfg.R4)
			a6, _ := parseOptionalAddr(r.cfg.R6)
			e.mu.Lock()
			if e.state == engineIdle && !e.resolverAddrs.any {
				e.resolverAddrs = newResolverAddresses(a4, a6)
			}
			e.mu.Unlock()
		}
	}
	// Discovery starts only once the composer diverts the client stack's replies to the resolver: started before
	// it, a fast answer to its one DDR query reached the device instead and discovery timed out (4 s) with no
	// upgrade (TestDiscoveryKeepsFallback, 2 of 24 stressed runs).
	// The DoH connection is dialed now, not on the first query: the first lookup after connecting skips the TCP and
	// TLS handshakes through the tunnel (Solomon push).
	if old != nil && old != e && !r.cfg.KeepConnections {
		// A new engine is a new relay session (a reconnect or a protocol switch): connections dialed through the
		// old one have no NAT state there and would hold the next query for the whole exchange timeout. Cached
		// answers stay (serve-stale answers known names at once).
		r.resetConnections()
	}
	if e != nil && !r.cfg.NoPrewarm {
		r.prewarmOn(e)
	}
	if e != nil && r.cfg.Discover && r.res != nil && !r.discovering.Swap(true) {
		crash.Go("mobile/resolver:351 r.discover", func() { r.discover() })
	}
}

// resetConnections closes every DoH connection; the next query or prewarm dials again (with resumption).
func (r *Resolver) resetConnections() {
	if r.doh != nil {
		r.doh.Reset()
	}
	if c := r.discovered.Load(); c != nil {
		c.Reset()
	}
	for _, c := range r.race {
		c.Reset()
	}
}

// prewarmEvery and prewarmWaitMax pace prewarmOn's wait for an engine that is still handshaking.
const (
	prewarmEvery   = 5 * time.Millisecond
	prewarmWaitMax = 60 * time.Second
)

// prewarmOn dials the DoH connections as soon as e runs: at once when it already does, else once its handshake
// finished (a SYN sent into an engine that does not run yet is lost and costs a TCP retransmission timeout).
func (r *Resolver) prewarmOn(e *Engine) {
	warm := func() {
		if c := r.dohClient(); c != nil {
			c.Prewarm()
		}
		for _, c := range r.race {
			c.Prewarm()
		}
	}
	running := func() (yes, never bool) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.state == engineRunning, e.state == engineStopped
	}
	if yes, _ := running(); yes {
		warm()
		return
	}
	crash.Go("mobile/resolver r.prewarmOn", func() {
		t := time.NewTicker(prewarmEvery)
		defer t.Stop()
		deadline := time.Now().Add(prewarmWaitMax)
		for now := range t.C {
			if r.closed.Load() || !r.attachedTo(e) || now.After(deadline) {
				return
			}
			yes, never := running()
			if never {
				return
			}
			if yes {
				warm()
				return
			}
		}
	})
}

// Detach takes the resolver off its engine's path. Packets to its addresses are then dropped by the engine's policy.
func (r *Resolver) Detach() {
	quiet()
	r.mu.Lock()
	e := r.engine
	r.engine = nil
	r.mu.Unlock()
	if e != nil {
		r.retire(e)
	}
}

// attachedTo reports whether e is the resolver's engine.
func (r *Resolver) attachedTo(e *Engine) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.engine == e
}

// retire takes the resolver off e's path after tunnel.ClientLinger: until then the client stack's late segments on
// e are still diverted (and dropped by a closed stack), so the device never sees them and never answers with resets.
// Its addresses stay dropped by e's policy either way. A later Attach to e keeps the resolver there.
func (r *Resolver) retire(e *Engine) {
	time.AfterFunc(tunnel.ClientLinger, func() {
		r.mu.Lock()
		current := r.engine
		r.mu.Unlock()
		if current != e {
			composerOf(e).resolver.CompareAndSwap(r, nil)
		}
	})
}

// AttachExemptions hands the exemption layer's plain-forwarded queries to the resolver (RS3, serve stage only).
// nil takes the resolver off the layer: in 标准 the plain forward returns, in the strict modes those queries are
// dropped (never sent in clear). The resolver must serve the exemption resolver's address (config "exempt").
func (r *Resolver) AttachExemptions(b *Bypass) {
	quiet()
	r.mu.Lock()
	old := r.bypass
	r.bypass = b
	r.mu.Unlock()
	if old != nil && old != b {
		r.releaseExemptions(old)
	}
	if b == nil || r.res == nil {
		return
	}
	res := r.res
	b.director.SetUpstream(func(packet []byte) bool {
		res.Take(packet)
		return true
	})
}

// releaseExemptions takes the resolver off an exemption layer. In 标准 the plain forward returns (today's
// behaviour); in the strict modes a query that cannot go over DoH must not go in clear either, so the layer then
// drops its non-exempt queries until the next connection restores the DNS settings (fail closed, as RS3 promises).
func (r *Resolver) releaseExemptions(b *Bypass) {
	if r.cfg.Mode == "standard" || r.res == nil {
		b.director.SetUpstream(nil)
		return
	}
	b.director.SetUpstream(func([]byte) bool { return true })
}

// ReadBatch blocks for the resolver's next packets toward the system (DNS answers, the TCP terminator's segments)
// and returns up to 64 in the engine's batch format; the packets' buffers are zeroed once copied. It returns an
// error once the resolver is closed. In the shadow stage it only waits for Close.
func (r *Resolver) ReadBatch() ([]byte, error) {
	quiet()
	if r.res == nil {
		<-r.ctx.Done()
		return nil, errResolverClosed
	}
	var batch []byte
	for len(batch) == 0 {
		p, err := r.res.Next(r.ctx)
		if err != nil {
			return nil, errResolverClosed
		}
		batch = appendBatchPacket(batch, p)
	}
	for count := 1; count < maxBatchPackets; count++ {
		packet := r.res.TryNext()
		if packet == nil {
			break
		}
		batch = appendBatchPacket(batch, packet)
	}
	return batch, nil
}

// appendBatchPacket appends packet in the engine's batch format and zeroes it. A packet the 16-bit length cannot
// frame is dropped, never truncated: a wrapped prefix would make the rest of it read as further packets.
func appendBatchPacket(batch, packet []byte) []byte {
	if len(packet) <= 65535 {
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(packet)))
		batch = append(batch, packet...)
	}
	clear(packet)
	return batch
}

// NetworkChanged closes the DoH connection after a network change; the next query dials again with resumption.
func (r *Resolver) NetworkChanged() {
	quiet()
	if r.doh != nil {
		r.doh.Reset()
	}
	if c := r.discovered.Load(); c != nil {
		c.Reset()
		if !r.cfg.NoPrewarm {
			c.Prewarm()
		}
	} else if r.doh != nil && !r.cfg.NoPrewarm {
		r.doh.Prewarm() // the next query finds a connection on the new network
	}
	for _, c := range r.spread {
		c.Reset()
	}
	for _, c := range r.race {
		c.Reset()
	}
	if r.steering != nil {
		r.steering.NetworkChanged()
	}
}

// resolverStats is StatsJSON's shape: counts and states only.
type resolverStats struct {
	Stage string `json:"stage"`
	// DNSPath is the core's part of TunnelStats.dnsPath: core-doh or core-plain while serving, else empty.
	DNSPath  string                `json:"dnsPath,omitempty"`
	Fault    bool                  `json:"fault"`
	Resolver *resolver.Stats       `json:"resolver,omitempty"`
	Shadow   *resolver.ShadowStats `json:"shadow,omitempty"`
	DoH      *doh.Stats            `json:"doh,omitempty"`
	Steering *resolver.SteerStats  `json:"steering,omitempty"`
	Stack    tunnel.ClientCounters `json:"stack"`
}

// StatsJSON returns the resolver's counts as JSON; they never contain a name or an address. "fault" true means the
// resolver dropped everything since a fault: the extension restores today's DNS settings at the next connection.
func (r *Resolver) StatsJSON() string {
	quiet()
	out := resolverStats{Stage: r.stage, Stack: r.stack.Counters()}
	if r.res != nil {
		s := r.res.Stats()
		out.Resolver, out.Fault = &s, s.Faulted
		out.DNSPath = "core-plain"
		if r.res.Encrypted() {
			out.DNSPath = "core-doh"
		}
	}
	if r.shadow != nil {
		s := r.shadow.Stats()
		out.Shadow = &s
	}
	if c := r.dohClient(); c != nil {
		s := c.Stats()
		out.DoH = &s
	}
	if r.steering != nil {
		s := r.steering.Stats()
		out.Steering = &s
	}
	data, err := json.Marshal(out)
	if err != nil {
		return "{}"
	}
	return string(data)
}

// Close stops the resolver: it leaves the engine's path and the exemption layer, closes the DoH connection and the
// client stack, and zeroes what it held. ReadBatch then returns an error.
func (r *Resolver) Close() {
	quiet()
	if r.closed.Swap(true) {
		return
	}
	r.AttachExemptions(nil)
	r.cancel()
	// The resolver first: once it is closed no query of it can reach the plain fallback, so the DoH failures the
	// next lines cause never turn into plain queries. Then the connections and the stack, while the engine still
	// diverts the stack's packets (their late segments are dropped, never delivered); the path last, after the linger.
	if r.res != nil {
		r.res.Close()
	}
	if r.shadow != nil {
		r.shadow.Close()
	}
	if r.doh != nil {
		r.doh.Close()
	}
	if c := r.discovered.Swap(nil); c != nil {
		c.Close()
	}
	for _, c := range r.spread {
		c.Close()
	}
	for _, c := range r.race {
		c.Close()
	}
	r.stack.Close()
	r.Detach()
}

// adopt is C10's entry for the shield's gate (through the composer, once shield/api.go has the seam): it takes over
// a flagged plaintext upload at packet, its first request segment, and resets the server's side through the tunnel.
// The caller drops packet when it returns true.
func (r *Resolver) adopt(packet []byte) bool {
	if !r.cfg.Accept || r.res == nil {
		return false
	}
	reset, ok := r.res.Adopt(packet)
	if ok {
		_ = r.output([][]byte{reset})
	}
	return ok
}

// steerAdapter is C8's decision in the shape of shield.Steerer (FlowStarted, RefusePort, RefuseListed): the shield's
// gate calls it through composerOf(e) once its seam lands; until then nothing calls it, and a nil one means today's
// behaviour.
type steerAdapter struct {
	s *resolver.Steering
	// listed reports whether a name is on tracker-core's DoH/HTTPDNS lists. Nil until resolvers.txt/httpdns.txt land
	// (then it is the shield's predicate): RefuseListed then refuses nothing.
	listed func(name []byte) bool
}

// FlowStarted feeds the valve with a new device flow.
func (a steerAdapter) FlowStarted() { a.s.FlowStarted(time.Now()) }

// RefusePort refuses a new flow to port 853 while armed.
func (a steerAdapter) RefusePort(port uint16) bool { return a.s.RefusePort(port) }

// RefuseListed refuses a new flow whose name is on the DoH or HTTPDNS lists, while armed. With no list yet it refuses
// nothing: the contract (shield/api.go) passes only listed names, but a caller passing any name must not reset it.
func (a steerAdapter) RefuseListed(name []byte) bool {
	if a.listed == nil {
		return false
	}
	return a.s.RefuseName(name, a.listed)
}

// steerer returns the adapter, or nil when steering is off.
func (r *Resolver) steerer() steerer {
	if r.steering == nil {
		return nil // an untyped nil: stored in shield.Steerer it compares equal to nil (no typed-nil panic)
	}
	return steerAdapter{s: r.steering}
}

// steerer is shield.Steerer's method set, until shield/api.go lands it; then this is that type.
type steerer interface {
	FlowStarted()
	RefusePort(port uint16) bool
	RefuseListed(name []byte) bool
}

// DoHKeyExchange returns the TLS key exchange group of the DoH upstream's last connection, for example
// "X25519MLKEM768" (诊断's per-layer key exchange, F7); "" when there is no DoH upstream or before its first
// connection. Also in StatsJSON as doh.KeyExchange.
func (r *Resolver) DoHKeyExchange() string {
	quiet()
	if c := r.dohClient(); c != nil {
		return c.KeyExchange()
	}
	return ""
}

// dohClient returns the DoH client in use: the configured one, or the one discovery verified.

func (r *Resolver) dohClient() *doh.Client {
	if r.doh != nil {
		return r.doh
	}
	return r.discovered.Load()
}

// discover runs RFC 9462 verified discovery once: the plain server's designations in priority order, each accepted
// only after one exchange over it succeeded with a certificate covering the plain server's address. The first that
// passes becomes the upstream (core-doh); the plain server stays the fallback. Nothing changes when none passes.
func (r *Resolver) discover() {
	defer close(r.discoverDone)
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	designations, err := doh.Discover(ctx, r.plain)
	if err != nil {
		return
	}
	for _, d := range designations {
		client, err := doh.New(doh.Config{URL: d.URL, Bootstrap: d.Bootstrap, Stack: r.stack, RootCAs: resolverRootCAs, VerifyIP: d.VerifyIP, Budget: r.budget})
		if err != nil {
			continue
		}
		if _, err := client.Exchange(ctx, discoveryCheck, nil); err != nil {
			client.Close()
			continue
		}
		if !r.discovered.CompareAndSwap(nil, client) {
			client.Close()
			return
		}
		if r.closed.Load() {
			// Close ran meanwhile: it may have swapped before our CAS, so this client is ours to close.
			if r.discovered.CompareAndSwap(client, nil) {
				client.Close()
			}
			return
		}
		if r.steering != nil {
			r.steering.NeverRefuse(client.Endpoint().Host)
		}
		r.res.SetUpstream(client, true, r.plain) // 标准 keeps its plain fallback inside the tunnel
		return
	}
}

// discoveryCheck is the query that proves a designated resolver works: SOA of the root, ID 0.
var discoveryCheck = []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 1}

// composedHooks is the engine's one shield slot holding both the resolver's hooks (Intercept of its addresses,
// Divert of the client stack's replies, the shadow's observations) and the shield's (D13-CORE-INT's SetShield gives
// its hooks to composerOf(e).setInner). The resolver comes first in Intercept and Divert.
type composedHooks struct {
	engine   *Engine
	resolver atomic.Pointer[Resolver]
	inner    atomic.Pointer[shieldSlot]
}

var composeMu sync.Mutex

// composerOf returns e's composed hooks, installing them in e's shield slot (keeping hooks already there as the
// inner shield) the first time.
func composerOf(e *Engine) *composedHooks {
	composeMu.Lock()
	defer composeMu.Unlock()
	current := e.shieldHooks()
	if c, ok := current.(*composedHooks); ok {
		return c
	}
	c := &composedHooks{engine: e}
	if current != nil {
		c.inner.Store(&shieldSlot{hooks: current})
	}
	e.setShield(c)
	return c
}

// setInner sets the shield's own hooks (D13-CORE-INT); nil removes them.
func (c *composedHooks) setInner(h shield.Hooks) {
	if h == nil {
		c.inner.Store(nil)
		return
	}
	c.inner.Store(&shieldSlot{hooks: h})
}

func (c *composedHooks) innerHooks() shield.Hooks {
	if s := c.inner.Load(); s != nil {
		return s.hooks
	}
	return nil
}

func (c *composedHooks) Intercept(packet []byte) bool {
	// Only while attached to this engine: a retired resolver lingers for its stack's late segments (Divert) only.
	if r := c.resolver.Load(); r != nil && r.res != nil && r.attachedTo(c.engine) && r.res.Intercept(packet) {
		return true
	}
	if h := c.innerHooks(); h != nil {
		return h.Intercept(packet)
	}
	return false
}

func (c *composedHooks) Outbound(packet []byte) shield.Verdict {
	if r := c.resolver.Load(); r != nil {
		if r.shadow != nil {
			r.shadow.Outbound(packet)
		}
		if r.res != nil && r.res.TakeFlow(packet) {
			return shield.Drop // an upload C10 adopted: the terminator answers it
		}
	}
	if h := c.innerHooks(); h != nil {
		return h.Outbound(packet)
	}
	return shield.Forward
}

func (c *composedHooks) Divert(packet []byte) bool {
	if r := c.resolver.Load(); r != nil && r.stack.Deliver(packet) {
		return true
	}
	if h := c.innerHooks(); h != nil {
		return h.Divert(packet)
	}
	return false
}

func (c *composedHooks) Inbound(packet []byte) shield.Verdict {
	if r := c.resolver.Load(); r != nil {
		if r.shadow != nil {
			r.shadow.Inbound(packet)
		}
		if r.res != nil && r.res.OwnsReply(packet) {
			return shield.Drop // the reset server side of an adopted upload
		}
	}
	if h := c.innerHooks(); h != nil {
		return h.Inbound(packet)
	}
	return shield.Forward
}
