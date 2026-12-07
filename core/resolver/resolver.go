// Package resolver is the core's filter-only resolver (DESIGN13 §3.4, C4 核内加密解析, D13-RESOLVE): system DNS sent
// to the resolver's addresses (r4 in 198.19.255.0/24, r6 in the tunnel's ULA prefix, and with 例外网络 the exemption
// resolver's address) is answered on the device for blocked and local names and otherwise sent, encrypted, to the
// profile's DNS provider through an Upstream that core/mobile wires to core/doh over the core's client stack inside
// the tunnel.
//
// It keeps DESIGN13's invariants:
//
//   - I1: the package cannot reach the network. It holds only the Upstream and Filter interfaces; its imports follow
//     the shield's rules (TestResolverImports): no net, crypto/tls, os, syscall or unsafe anywhere.
//   - I7 fail closed: a packet to a served address is always taken, never forwarded: answered, or dropped. A panic
//     moves the resolver to a reported fault in which it drops every such packet; the engine's packet policy drops
//     the addresses too, so a missing resolver cannot leak a query past the relay either (TestNoResolverEgress).
//   - I8 name hygiene: a name is decoded only into a fixed slot, zeroed after the verdict; query and answer buffers
//     are zeroed when the answer has been handed on. The answer cache (cache.go, on unless Config.DisableCache)
//     keeps answers per name in memory only, until their TTL and stale windows end, the upstream changes or the
//     resolver closes, and zeroes them when dropped.
//   - Fidelity (edns.go): the client sees its own ID and EDNS state; otherwise the server's answer.
package resolver

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Upstream sends a prepared query (ID 0, our EDNS record) and returns the answer appended to buf[:0]. core/doh's
// Client implements it; core/mobile also wires the plain fallback of 标准 through the client stack.
type Upstream interface {
	Exchange(ctx context.Context, query, buf []byte) ([]byte, error)
}

// AsyncUpstream is an Upstream that can answer without a waiting goroutine (core/doh's Client): done receives the
// answer appended to buf[:0], or the error, exactly once, and must not block. The resolver then holds no goroutine
// per query in flight, only its buffers.
type AsyncUpstream interface {
	Upstream
	ExchangeAsync(query, buf []byte, done func(answer []byte, err error))
}

// Filter is the shield's DNS-layer decision, the same shape as shield.NameFilter in core/shield/api.go (the shield
// stewards that contract; this local copy is replaced by it when the seam lands, ROADMAP16 lead decision of
// 2026-12-02). Verdict decides a question's name (lowercase, no trailing dot, in a slot zeroed after the call; the
// filter must not keep it); AnswerVerdict decides a whole upstream answer (the CNAME and HTTPS/SVCB alias walk,
// DESIGN13 C5). service is the tracker catalogue's id of a blocked name, for the report. A nil filter blocks nothing:
// the resolver is then encrypted-only.
type Filter interface {
	Verdict(name []byte) (block bool, service uint16)
	AnswerVerdict(msg []byte) (block bool, service uint16)
}

// Config configures a Resolver.
type Config struct {
	// Addresses are the served addresses: r4, r6 and, with 例外网络, the exemption resolver's (RS3). At most four.
	Addresses []netip.Addr
	// Upstream is required.
	Upstream Upstream
	// Encrypted says the upstream is encrypted (DoH or DoT); only then is resolver.arpa answered locally.
	Encrypted bool
	// Fallback, when set, is asked when Upstream fails: 标准's plain DNS inside the tunnel (not weaker than today;
	// reported). Strict modes leave it nil.
	Fallback Upstream
	// Strict: a query that cannot be answered gets no answer at all (strict modes, until G1 clears SERVFAIL).
	// Otherwise it gets SERVFAIL.
	Strict bool
	// Filter, when set, blocks names.
	Filter Filter
	// Probe, when set, answers the authenticated DNS path probe (C6); every other name under its zone goes on as
	// usual.
	Probe *Probe
	// Spread, with two or more encrypted upstreams, is 分散解析 (实验性): each registrable domain always goes to
	// the same one of them. Upstream must be Spread[0]; the plain Fallback, if any, stays shared.
	Spread []Upstream
	// Steering, when set, is C8's decision (实验性): the resolver tells it about system queries and passed probes.
	Steering *Steering
	// Rebind is the 局域网重绑定防护 mode: the zero value counts private-only answers; RebindBlock (实验性, only
	// where the device may reach its LAN) answers them with no data.
	Rebind RebindMode
	// DisableCache turns off the answer cache with prefetch and serve-stale (cache.go); the zero value keeps it on.
	DisableCache bool
	// Race are further upstreams asked in parallel with the upstream in use (fast.go; not with 分散解析); the
	// first good answer wins. RaceHedge delays them (0: at once).
	Race      []Upstream
	RaceHedge time.Duration
	// ColdPlain (标准 only, off by default): while no encrypted upstream has a warm connection (Warmer), a client's
	// query also goes to the plain Fallback inside the tunnel, and the first good answer wins (fast.go).
	ColdPlain bool
	// Siblings turns on the A/AAAA sibling fetch (fast.go; with the cache only). core/mobile turns it on.
	Siblings bool
}

const (
	// MaxInFlight bounds queries waiting for the upstream (DESIGN13 §7.1: 64).
	MaxInFlight = 64
	// queueSize and queueBytes bound the packets waiting for the device, in number and in bytes.
	queueSize  = 256
	queueBytes = 256 << 10
	// maxQuery bounds a query the resolver takes.
	maxQuery = 4096
	// exchangeTimeout bounds one query's upstream work, fallback included.
	exchangeTimeout = 8 * time.Second
	maxAddresses    = 4
)

// Resolver is the core's resolver. Its methods are safe for concurrent use.
type Resolver struct {
	cfg    Config
	addrs  [maxAddresses]netip.Addr
	naddrs int
	filter atomic.Pointer[filterSlot]
	up     atomic.Pointer[upstreamSlot]

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	sem    chan struct{}
	out    chan []byte
	tcp    *terminator

	// queued counts the bytes waiting in out.
	queued atomic.Int64
	// adoptedFlows counts C10's adopted connections: TakeFlow and OwnsReply cost one load while it is 0.
	adoptedFlows atomic.Int64
	faulted      atomic.Bool
	// mu orders Close after every wg.Add of a query that saw the resolver open.
	mu     sync.RWMutex
	closed atomic.Bool
	stats  counters
	// cache is the answer cache, or nil (Config.DisableCache).
	cache *answerCache
	// racer is the parallel race over the upstream in use and Config.Race, or nil.
	racer *raceUpstream
	// inflight holds the queries waiting on an identical one already upstream (with the cache only).
	inflightMu sync.Mutex
	inflight   map[string][]waiter
}

// waiter is a query answered with another's upstream answer.
type waiter struct {
	j     *job
	limit int
	to    replier
}

// maxWaiters bounds the queries waiting on one upstream query.
const maxWaiters = 16

type filterSlot struct{ f Filter }

// upstreamSlot is the upstream in use; SetUpstream replaces it (RFC 9462 discovery upgrades a plain upstream).
type upstreamSlot struct {
	up        Upstream
	encrypted bool
	// fallback is 标准's plain upstream inside the tunnel, or nil; it stays with the slot when discovery upgrades it.
	fallback Upstream
}

func (r *Resolver) upstream() *upstreamSlot { return r.up.Load() }

// SetUpstream replaces the upstream for the queries that start from now on; encrypted says whether it is, and
// fallback is what a failed query falls back to (标准's plain server inside the tunnel, or nil).
func (r *Resolver) SetUpstream(up Upstream, encrypted bool, fallback Upstream) {
	if up != nil {
		r.up.Store(&upstreamSlot{up: up, encrypted: encrypted, fallback: fallback})
		if r.cache != nil {
			r.cache.clear() // another provider's answers are not this one's
		}
	}
}

// fallbackFor returns the fallback of a query, or nil. With 分散解析 only the primary provider's own queries fall
// back: the plain fallback is the primary's server, and another provider's sites must not reach it.
func (r *Resolver) fallbackFor(j *job) Upstream {
	if len(r.cfg.Spread) > 1 && j.shard != 0 {
		return nil
	}
	return r.upstream().fallback
}

// upstreamFor returns the upstream of a query: its 分散解析 provider when spreading, else the upstream in use.
func (r *Resolver) upstreamFor(j *job) Upstream {
	return r.upstreamForShard(j.shard)
}

// Encrypted reports whether the upstream in use is encrypted.
func (r *Resolver) Encrypted() bool { return r.upstream().encrypted }

// New returns a resolver.
func New(cfg Config) (*Resolver, error) {
	if cfg.Upstream == nil {
		return nil, errors.New("resolver: no upstream")
	}
	if len(cfg.Addresses) == 0 || len(cfg.Addresses) > maxAddresses {
		return nil, errors.New("resolver: one to four served addresses")
	}
	r := &Resolver{cfg: cfg, sem: make(chan struct{}, MaxInFlight), out: make(chan []byte, queueSize)}
	for _, a := range cfg.Addresses {
		if !a.IsValid() || a.IsUnspecified() {
			return nil, errors.New("resolver: invalid served address")
		}
		r.addrs[r.naddrs] = a.Unmap()
		r.naddrs++
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.up.Store(&upstreamSlot{up: cfg.Upstream, encrypted: cfg.Encrypted, fallback: cfg.Fallback})
	r.tcp = newTerminator(r)
	if (len(cfg.Race) > 0 || cfg.ColdPlain) && len(cfg.Spread) <= 1 {
		r.racer = &raceUpstream{r: r}
	}
	if !cfg.DisableCache {
		r.cache = newAnswerCache(nil)
	}
	if cfg.Filter != nil {
		r.SetFilter(cfg.Filter)
	}
	return r, nil
}

// SetFilter replaces the filter; nil removes it.
func (r *Resolver) SetFilter(f Filter) {
	if f == nil {
		r.filter.Store(nil)
		return
	}
	r.filter.Store(&filterSlot{f: f})
}

// Serves reports whether packet is addressed to one of the resolver's addresses (IPv4 also written as an
// IPv4-mapped IPv6 address). It does not allocate.
func (r *Resolver) Serves(packet []byte) bool {
	var dst netip.Addr
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		dst = netip.AddrFrom4([4]byte(packet[16:20]))
	case len(packet) >= 40 && packet[0]>>4 == 6:
		dst = netip.AddrFrom16([16]byte(packet[24:40])).Unmap()
	default:
		return false
	}
	for _, a := range r.addrs[:r.naddrs] {
		if a == dst {
			return true
		}
	}
	return false
}

// Intercept takes a device packet addressed to the resolver and reports whether it did (shield.Hooks.Intercept). A
// taken packet never continues toward the tunnel: it is answered or dropped (I7).
func (r *Resolver) Intercept(packet []byte) bool {
	if !r.Serves(packet) {
		return false
	}
	r.Take(packet)
	return true
}

// Take handles a packet addressed to the resolver: a DNS query over UDP or TCP to port 53 is answered toward the
// device; anything else is dropped. The packet is valid only during the call. The exemption resolver hands its
// non-exempt queries here (RS3).
func (r *Resolver) Take(packet []byte) {
	defer r.recoverFault()
	if r.faulted.Load() || r.closed.Load() {
		r.stats.dropped.Add(1)
		return
	}
	var p ipPacket
	if !parseIP(packet, &p) || p.dstPort != 53 {
		r.stats.dropped.Add(1)
		return
	}
	switch p.proto {
	case protoUDP:
		r.stats.udp.Add(1)
		r.resolve(p.payload, clientLimitUDP, &udpReply{from: netip.AddrPortFrom(p.dst, p.dstPort), to: netip.AddrPortFrom(p.src, p.srcPort)})
	case protoTCP:
		r.tcp.segment(&p)
	default:
		r.stats.dropped.Add(1)
	}
}

// clientLimitUDP marks a UDP client: its limit comes from its query.
const clientLimitUDP = -1

// recoverFault turns a panic into the fault state: every later packet to a served address is dropped, and Stats
// reports the fault so the extension restores today's DNS settings at the next connection.
func (r *Resolver) recoverFault() {
	if v := recover(); v != nil {
		r.faulted.Store(true)
		r.stats.faults.Add(1)
		if st := r.cfg.Steering; st != nil {
			st.Disable() // apps must not be steered toward a resolver that drops everything
		}
	}
}

// Faulted reports whether the resolver is in the fault state.
func (r *Resolver) Faulted() bool { return r.faulted.Load() }

// replier delivers an answer toward the device.
type replier interface {
	reply(r *Resolver, answer []byte)
}

// job is one query in flight. Its buffers are zeroed before it returns to the pool.
type job struct {
	// shard is the 分散解析 provider index, chosen from the name before its slot is zeroed.
	shard  int
	msg    []byte
	m, am  message
	query  []byte
	answer []byte
	out    []byte
	// key is the query's cache key ("" without a cache); cached marks an answer replayed from the cache; lead marks
	// the upstream query identical ones wait on.
	key    string
	cached bool
	lead   bool
}

// jobs pools the per-query state. A waiting query holds only its message and the prepared query; the answer and the
// restored answer are allocated when the answer arrives.
var jobs = sync.Pool{New: func() any {
	return &job{msg: make([]byte, 0, 512), query: make([]byte, 0, 640)}
}}

func (j *job) release() {
	clear(j.msg[:cap(j.msg)])
	clear(j.query[:cap(j.query)])
	clear(j.answer[:cap(j.answer)])
	clear(j.out[:cap(j.out)])
	j.m.q.name.wipe()
	j.am.q.name.wipe()
	j.answer, j.out = nil, nil
	j.key, j.cached, j.lead = "", false, false
	if cap(j.msg) > 4096 {
		j.msg = make([]byte, 0, 512) // a rare large query does not pin its buffer in the pool
	}
	jobs.Put(j)
}

// resolve answers one DNS message from a client. limit is the client's size limit, or clientLimitUDP. It reports
// whether an answer was or will be handed to to; a query that gets none (malformed, the in-flight limit, a strict
// failure later on) is the client's to retry.
func (r *Resolver) resolve(msg []byte, limit int, to replier) (answering bool) {
	h, err := readHeader(msg)
	if err != nil || h.response || len(msg) > maxQuery {
		r.stats.malformed.Add(1)
		return false
	}
	r.stats.queries.Add(1)
	if st := r.cfg.Steering; st != nil {
		st.SystemQuery(time.Now())
	}
	j := jobs.Get().(*job)
	j.msg = append(j.msg[:0], msg...)
	if h.opcode != 0 {
		r.stats.local.Add(1)
		j.out = appendError(j.out[:0], j.msg, h, 4, nil) // NOTIMP
		to.reply(r, j.out)
		j.release()
		return true
	}
	if err := parse(j.msg, &j.m); err != nil || j.m.h.an != 0 || j.m.h.ns != 0 {
		r.stats.malformed.Add(1)
		j.out = appendError(j.out[:0], j.msg, h, rcodeFormErr, nil)
		to.reply(r, j.out)
		j.release()
		return true
	}
	if limit == clientLimitUDP {
		limit = clientLimit(&j.m)
	}
	if j.m.opt.present && j.m.opt.version != 0 {
		// RFC 6891 §6.1.3: an EDNS version we do not speak gets BADVERS (extended RCODE 16) with our version 0.
		j.m.q.name.wipe()
		r.stats.local.Add(1)
		j.out = appendError(j.out[:0], j.msg, j.m.h, rcodeNoError, &j.m)
		j.out = appendOPT(j.out, upstreamUDPSize, 1, 0, 0, nil)
		j.out[11] = 1
		to.reply(r, j.out)
		j.release()
		return true
	}
	j.shard = 0
	if k := len(r.cfg.Spread); k > 1 {
		j.shard = shardOf(j.m.q.name.bytes(), k)
	}
	if r.local(j, to) {
		j.release()
		return true
	}
	if r.cache != nil {
		j.key = cacheKey(j.msg, &j.m)
		if hit, state, refresh := r.cache.lookup(j.key); state != cacheMiss {
			r.stats.cacheHits.Add(1)
			if state == cacheStale {
				r.stats.staleServed.Add(1)
			}
			if refresh != nil {
				r.refresh(refresh)
			}
			j.cached = true
			func() {
				defer r.recoverFault()
				r.answer(j, limit, to, hit, nil)
			}()
			j.release()
			return true
		}
		if r.join(j, limit, to) {
			return true // answered with the identical query's answer
		}
	}
	select {
	case r.sem <- struct{}{}:
	default:
		r.stats.busy.Add(1)
		j.release()
		return false
	}
	if j.key != "" {
		r.lead(j)
		if r.cfg.Siblings {
			r.sibling(j)
		}
	}
	if async, ok := r.upstreamFor(j).(AsyncUpstream); ok {
		r.startAsync(async, j, limit, to)
		return true
	}
	r.mu.RLock()
	if r.closed.Load() {
		r.mu.RUnlock()
		<-r.sem
		if j.lead {
			r.answerWaiters(j, nil, errClosed) // closed: they are abandoned
		}
		j.release()
		return false
	}
	r.wg.Add(1)
	r.mu.RUnlock()
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()
		defer j.release()
		defer r.recoverFault()
		r.exchange(j, limit, to)
	}()
	return true
}

// local answers on the device what never goes upstream, and reports whether it did. The name slot is zeroed after
// the verdict.
func (r *Resolver) local(j *job, to replier) bool {
	defer j.m.q.name.wipe()
	name := j.m.q.name.bytes()
	if r.cfg.Probe != nil && j.m.q.qtype == typeTXT && j.m.q.qclass == classINET {
		var text [16]byte
		if r.cfg.Probe.answer(name, &text) {
			r.stats.probes.Add(1)
			if st := r.cfg.Steering; st != nil {
				st.ProbePassed(time.Now()) // the system's DNS demonstrably reaches this resolver
			}
			r.stats.local.Add(1)
			j.out = appendTXT(j.out[:0], j.msg, &j.m, text[:])
			to.reply(r, j.out)
			return true
		}
	}
	var addr []byte
	rcode := uint8(rcodeNoError)
	switch localFor(name) {
	case localLoopback:
		switch j.m.q.qtype {
		case typeA:
			addr = []byte{127, 0, 0, 1}
		case typeAAAA:
			addr = []byte{15: 1}
		}
	case localNXDomain:
		rcode = rcodeNXDomain
	case localResolverArpa:
		if !r.upstream().encrypted {
			return false
		}
	default:
		slot := r.filter.Load()
		if slot == nil {
			return false
		}
		if block, _ := slot.f.Verdict(name); !block {
			return false
		}
		r.stats.blocked.Add(1)
	}
	r.stats.local.Add(1)
	j.out = appendLocal(j.out[:0], j.msg, &j.m, rcode, addr)
	to.reply(r, j.out)
	return true
}

// exchange asks the upstream (then the fallback) and answers the client, waiting on its own goroutine.
func (r *Resolver) exchange(j *job, limit int, to replier) {
	ctx, cancel := context.WithTimeout(context.WithValue(r.ctx, clientQueryKey{}, true), exchangeTimeout)
	defer cancel()
	j.query = prepareQuery(j.query[:0], j.msg, &j.m)
	start := time.Now()
	answer, err := r.upstreamFor(j).Exchange(ctx, j.query, nil)
	if err == nil {
		r.stats.latency.observe(time.Since(start))
	} else {
		r.stats.upstreamFailures.Add(1)
		if fb := r.fallbackFor(j); fb != nil && r.ctx.Err() == nil {
			r.stats.fallback.Add(1)
			answer, err = fb.Exchange(ctx, j.query, nil)
		}
	}
	r.answer(j, limit, to, answer, err)
}

// join parks j behind an identical query already upstream and reports whether it did.
func (r *Resolver) join(j *job, limit int, to replier) bool {
	r.inflightMu.Lock()
	defer r.inflightMu.Unlock()
	ws, ok := r.inflight[j.key]
	if !ok || len(ws) >= maxWaiters {
		return false
	}
	r.inflight[j.key] = append(ws, waiter{j: j, limit: limit, to: to})
	r.stats.coalesced.Add(1)
	return true
}

// lead makes j the query identical ones wait on, unless one already is.
func (r *Resolver) lead(j *job) {
	r.inflightMu.Lock()
	defer r.inflightMu.Unlock()
	if r.inflight == nil {
		r.inflight = map[string][]waiter{}
	}
	if _, ok := r.inflight[j.key]; !ok {
		r.inflight[j.key] = nil
		j.lead = true
	}
}

// answerWaiters answers the queries waiting on j with copies of its upstream answer (or its failure).
func (r *Resolver) answerWaiters(j *job, answer []byte, err error) {
	r.inflightMu.Lock()
	ws := r.inflight[j.key]
	delete(r.inflight, j.key)
	r.inflightMu.Unlock()
	j.lead = false
	for _, w := range ws {
		func() {
			defer w.j.release()
			defer r.recoverFault()
			var a []byte
			if answer != nil {
				a = append([]byte(nil), answer...)
			}
			w.j.query = append(w.j.query[:0], j.query...)
			w.j.cached = true // the leader stores it
			r.answer(w.j, w.limit, w.to, a, err)
		}()
	}
}

// refresh asks the upstream again for a cached question in the background (prefetch, or a stale entry answered),
// within the in-flight limit, and stores the answer.
func (r *Resolver) refresh(job *refreshJob) {
	r.mu.RLock()
	if r.closed.Load() {
		r.mu.RUnlock()
		r.cache.done(job.key)
		return
	}
	select {
	case r.sem <- struct{}{}:
	default:
		r.mu.RUnlock()
		r.cache.done(job.key) // busy: the next hit tries again
		return
	}
	r.wg.Add(1)
	r.mu.RUnlock()
	r.stats.prefetches.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()
		defer r.cache.done(job.key)
		defer r.recoverFault()
		up := r.upstreamForShard(job.shard)
		ctx, cancel := context.WithTimeout(r.ctx, exchangeTimeout)
		defer cancel()
		answer, err := up.Exchange(ctx, job.query, nil)
		if err != nil {
			r.stats.upstreamFailures.Add(1)
			return
		}
		var qm, am message
		if parse(job.query, &qm) != nil || parse(answer, &am) != nil || !sameQuestion(job.query, &qm, answer, &am) {
			return
		}
		qm.q.name.wipe()
		am.q.name.wipe()
		r.cache.store(job.key, answer, job.query, job.shard)
		clear(answer)
	}()
}

// startAsync asks an asynchronous upstream; the answer completes the query from the upstream's goroutine, and only
// a failure that needs the plain fallback takes a goroutine of its own.
func (r *Resolver) startAsync(up AsyncUpstream, j *job, limit int, to replier) {
	j.query = prepareQuery(j.query[:0], j.msg, &j.m)
	start := time.Now()
	up.ExchangeAsync(j.query, nil, func(answer []byte, err error) {
		if err == nil {
			r.stats.latency.observe(time.Since(start))
		} else {
			r.stats.upstreamFailures.Add(1)
			r.mu.RLock()
			if fb := r.fallbackFor(j); fb != nil && r.ctx.Err() == nil && !r.closed.Load() {
				// Close waits for this goroutine (wg), so no plain query starts after Close returns.
				r.wg.Add(1)
				r.mu.RUnlock()
				r.stats.fallback.Add(1)
				go func() {
					defer r.wg.Done()
					defer r.finishJob(j)
					// exchangeTimeout bounds the whole query, the upstream's attempt included.
					ctx, cancel := context.WithDeadline(r.ctx, start.Add(exchangeTimeout))
					defer cancel()
					answer, err := fb.Exchange(ctx, j.query, nil)
					r.answerSafe(j, limit, to, answer, err)
				}()
				return
			}
			r.mu.RUnlock()
		}
		defer r.finishJob(j)
		r.answerSafe(j, limit, to, answer, err)
	})
}

// finishJob returns an asynchronous query's slot and buffers.
func (r *Resolver) finishJob(j *job) {
	<-r.sem
	j.release()
}

// answerSafe is answer on an upstream's goroutine: a panic becomes the resolver's fault, never the upstream's.
func (r *Resolver) answerSafe(j *job, limit int, to replier, answer []byte, err error) {
	defer r.recoverFault()
	r.answer(j, limit, to, answer, err)
}

// answer turns the upstream's answer (or failure) into the client's answer.
func (r *Resolver) answer(j *job, limit int, to replier, answer []byte, err error) {
	j.answer = answer
	if j.lead {
		r.answerWaiters(j, answer, err)
	}
	if r.closed.Load() {
		abandon(to)
		return
	}
	if err != nil && r.cache != nil && j.key != "" && r.ctx.Err() == nil {
		if stale := r.cache.stale(j.key); stale != nil {
			// RFC 8767: the last answer, with a short TTL, rather than SERVFAIL or silence.
			r.stats.staleServed.Add(1)
			answer, err, j.cached = stale, nil, true
			j.answer = answer
		}
	}
	if err == nil {
		err = parse(answer, &j.am)
		if err == nil && r.cache != nil && j.key != "" && !j.cached && sameQuestion(j.msg, &j.m, answer, &j.am) {
			r.cache.store(j.key, answer, j.query, j.shard)
		}
	}
	if err == nil && j.am.h.rcode == rcodeNoError && r.cfg.Rebind != RebindOff && privateOnly(answer, &j.am) &&
		!rebindAllowed(j.am.q.name.bytes()) {
		r.stats.rebind.Add(1)
		if r.cfg.Rebind == RebindBlock {
			j.am.q.name.wipe()
			j.out = appendLocal(j.out[:0], j.msg, &j.m, rcodeNoError, nil)
			to.reply(r, j.out)
			return
		}
	}
	if err == nil && j.am.h.rcode == rcodeNoError {
		if slot := r.filter.Load(); slot != nil {
			if block, _ := slot.f.AnswerVerdict(answer); block {
				// An alias into a listed name (CNAME cloaking): the blocked answer, as for a listed question.
				j.am.q.name.wipe()
				r.stats.blocked.Add(1)
				j.out = appendLocal(j.out[:0], j.msg, &j.m, rcodeNoError, nil)
				to.reply(r, j.out)
				return
			}
		}
	}
	if err == nil {
		var truncated, passed bool
		j.out, truncated, passed, err = restoreAnswer(make([]byte, 0, len(answer)+16), j.msg, &j.m, answer, &j.am, limit)
		j.am.q.name.wipe()
		if err == nil {
			if truncated {
				r.stats.truncated.Add(1)
			}
			if passed {
				r.stats.optPassed.Add(1)
			}
			r.stats.answered.Add(1)
			to.reply(r, j.out)
			return
		}
	}
	if r.ctx.Err() != nil {
		abandon(to)
		return
	}
	r.stats.failed.Add(1)
	if r.cfg.Strict {
		abandon(to) // no answer: the client retries, and nothing ever leaves in clear
		return
	}
	j.out = appendError(j.out[:0], j.msg, j.m.h, rcodeServFail, &j.m)
	if j.m.opt.present {
		j.out = appendOPT(j.out, upstreamUDPSize, 0, 0, j.m.opt.flags&0x8000, nil)
		j.out[11] = 1
	}
	to.reply(r, j.out)
}

// abandoner is a replier that must learn that no answer will come (the TCP terminator's connections).
type abandoner interface{ abandon() }

func abandon(to replier) {
	if a, ok := to.(abandoner); ok {
		a.abandon()
	}
}

// udpReply answers a UDP query from the address it was sent to.
type udpReply struct {
	from, to netip.AddrPort
}

func (u *udpReply) reply(r *Resolver, answer []byte) {
	packet := appendUDP(make([]byte, 0, 48+len(answer)), u.from, u.to, answer)
	if packet == nil {
		r.stats.queueFull.Add(1)
		return
	}
	r.enqueue(packet)
}

// enqueue hands a packet to the device queue, or drops it when the queue is full.
func (r *Resolver) enqueue(packet []byte) {
	if r.closed.Load() {
		clear(packet)
		return
	}
	// The queue is bounded in bytes too: a stalled reader holds at most queueBytes, whatever the answers' sizes.
	if r.queued.Add(int64(len(packet))) > queueBytes {
		r.queued.Add(-int64(len(packet)))
		r.stats.queueFull.Add(1)
		clear(packet)
		return
	}
	select {
	case r.out <- packet:
	default:
		r.queued.Add(-int64(len(packet)))
		r.stats.queueFull.Add(1)
		clear(packet)
	}
}

// Next waits for the next packet toward the device. The caller owns it and should zero it once handed on.
func (r *Resolver) Next(ctx context.Context) ([]byte, error) {
	select {
	case p := <-r.out:
		r.queued.Add(-int64(len(p)))
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.ctx.Done():
		return nil, errClosed
	}
}

// TryNext returns the next packet toward the device, or nil.
func (r *Resolver) TryNext() []byte {
	select {
	case p := <-r.out:
		r.queued.Add(-int64(len(p)))
		return p
	default:
		return nil
	}
}

var errClosed = errors.New("resolver: closed")

// Close stops the resolver: queries in flight are abandoned, the TCP terminator's connections dropped, and queued
// packets zeroed.
func (r *Resolver) Close() {
	r.mu.Lock()
	already := r.closed.Swap(true)
	r.mu.Unlock()
	if already {
		return
	}
	if st := r.cfg.Steering; st != nil {
		st.Disable()
	}
	r.cancel()
	r.wg.Wait()
	r.tcp.close()
	if r.cache != nil {
		r.cache.clear()
	}
	for {
		select {
		case p := <-r.out:
			clear(p)
		default:
			return
		}
	}
}
