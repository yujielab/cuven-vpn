package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// 快速解析 (DESIGN19, r17-dnsfast; switch Config.Fast, default on in core/mobile): resolution speed through the
// tunnel. When on, every query that passed the local answers and the filter's question verdict goes through:
//
//   - an answer cache, in memory only and bounded in entries and bytes, keyed by the lowercased question and the
//     query's RD/AD/CD and DO bits. TTLs are counted down on every answer. Answers are cached only as the upstream
//     sent them (ID 0, our EDNS record, never a client subnet: prepareQuery strips ECS), and the rebind check and
//     the filter's answer verdict run again on every cached answer, so a changed filter applies at once.
//   - serve-stale (RFC 8767, with Unbound's serve-expired behaviour): an expired answer up to StaleFor old is
//     answered at once with a 30 s TTL and refreshed in the background.
//   - prefetch: an answer asked at least twice is refreshed before it expires, on a hit in its last tenth and by a
//     sweep every few seconds while the device is asking; the hit count halves on each refresh, so names nobody
//     asks any more fall out.
//   - coalescing: identical questions in flight share one upstream exchange.
//   - a parallel race: the primary upstream and Config.Race (further connections or providers) are asked at once
//     (RaceHedge apart); the first good answer wins and the rest are cancelled and zeroed. 标准's plain fallback
//     joins the race after FallbackHedge when set, else only after every encrypted upstream failed. With 分散解析
//     each name keeps to its one provider: no race across providers.
//   - happy eyeballs: a missed A or AAAA question also fetches the other family in the background, so the stub's
//     second question (RFC 8305 asks both) hits the cache or joins the flight.
//
// This relaxes I8 while on: names stay in memory as cache keys until they expire or the resolver closes, never
// leaving the process and never reported; Close zeroes the cache.

const (
	// defaultCacheEntries and cacheBytes bound the cache.
	defaultCacheEntries = 2048
	cacheBytes          = 1 << 20
	// defaultStaleFor is how long past its TTL an answer is still served (refreshed in the background).
	defaultStaleFor = 6 * time.Hour
	// staleTTL is the TTL of a stale answer (RFC 8767 §4).
	staleTTL = 30
	// negativeTTL is the TTL of a negative answer without an SOA record.
	negativeTTL = 30
	// maxTTL caps a cached TTL.
	maxTTL = 86400
	// sweepEvery, sweepAhead and sweepMax pace the prefetch sweep; sweepIdle stops it while the device is quiet.
	sweepEvery = 5 * time.Second
	sweepAhead = 12 * time.Second
	sweepMax   = 8
	sweepIdle  = 2 * time.Minute
	// maxWaiters bounds the clients sharing one flight.
	maxWaiters = 32
)

var errNoUpstream = errors.New("resolver: every upstream failed")

// entry is one cached answer.
type entry struct {
	answer []byte // as the upstream sent it
	query  []byte // the prepared query, for refreshes
	stored time.Time
	used   time.Time
	ttl    time.Duration
	hits   uint32
	shard  int
}

func (e *entry) size() int { return len(e.answer) + len(e.query) + 128 }

// waiter is a client query waiting on a flight. Its job is the waiter's until answered.
type waiter struct {
	j     *job
	limit int
	to    replier
}

// flight is one upstream exchange in progress.
type flight struct {
	waiters []waiter
}

// fastCache is the fast layer's state.
type fastCache struct {
	mu       sync.Mutex
	entries  map[string]*entry
	flights  map[string]*flight
	bytes    int
	max      int
	staleFor time.Duration
	lastAsk  time.Time
}

func newFastCache(cfg *Config) *fastCache {
	fc := &fastCache{entries: map[string]*entry{}, flights: map[string]*flight{}, max: cfg.CacheEntries,
		staleFor: cfg.StaleFor}
	if fc.max <= 0 {
		fc.max = defaultCacheEntries
	}
	if fc.staleFor == 0 {
		fc.staleFor = defaultStaleFor
	}
	if fc.staleFor < 0 {
		fc.staleFor = 0
	}
	return fc
}

// cacheKey is the lowercased question and the query bits that change an answer.
func cacheKey(msg []byte, m *message) string {
	q := msg[m.q.start:m.q.end]
	b := make([]byte, len(q), len(q)+3)
	for i, c := range q {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	flags := m.h.flags & 0x0130
	do := byte(0)
	if m.opt.present && m.opt.flags&0x8000 != 0 {
		do = 1
	}
	b = append(b, byte(flags>>8), byte(flags), do)
	return string(b)
}

// siblingType returns the other address family's type, or 0.
func siblingType(t uint16) uint16 {
	switch t {
	case typeA:
		return typeAAAA
	case typeAAAA:
		return typeA
	}
	return 0
}

// keyType returns the question type in a cache key; withType returns the key with another type.
func keyType(key string) uint16 {
	n := len(key) - 3 - 4
	return uint16(key[n])<<8 | uint16(key[n+1])
}

func withType(key string, t uint16) string {
	b := []byte(key)
	n := len(b) - 3 - 4
	b[n], b[n+1] = byte(t>>8), byte(t)
	return string(b)
}

// queryWithType returns a copy of a prepared query with another question type; qlen is the question's length.
func queryWithType(query []byte, qlen int, t uint16) []byte {
	q := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(q[dnsHeaderLen+qlen-4:], t)
	return q
}

// walkRecords calls fn with the offset of each record's TTL field, skipping the OPT record.
func walkRecords(msg []byte, m *message, fn func(ttlOff int, rtype uint16, section int)) bool {
	off := m.sections
	total := int(m.h.an) + int(m.h.ns) + int(m.h.ar)
	for i := range total {
		var err error
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return false
		}
		rtype := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		section := 0
		switch {
		case i >= int(m.h.an)+int(m.h.ns):
			section = 2
		case i >= int(m.h.an):
			section = 1
		}
		if rtype != typeOPT {
			fn(off+4, rtype, section)
		}
		off += 10 + rdlen
		if off > len(msg) {
			return false
		}
	}
	return true
}

// answerTTL is how long an upstream answer may be cached, or 0 when it may not.
func answerTTL(msg []byte, m *message) time.Duration {
	if !m.h.response || m.h.truncated || (m.h.rcode != rcodeNoError && m.h.rcode != rcodeNXDomain) {
		return 0
	}
	minTTL := uint32(maxTTL)
	seen := false
	ok := walkRecords(msg, m, func(o int, rtype uint16, section int) {
		if section == 2 {
			return
		}
		ttl := binary.BigEndian.Uint32(msg[o:])
		if rtype == typeSOA && section == 1 && o+6 < len(msg) {
			// RFC 2308 §5: a negative answer lives min(SOA TTL, SOA MINIMUM); MINIMUM is the RDATA's last field.
			rdlen := int(binary.BigEndian.Uint16(msg[o+4:]))
			if end := o + 6 + rdlen; rdlen >= 4 && end <= len(msg) {
				ttl = min(ttl, binary.BigEndian.Uint32(msg[end-4:]))
			}
		}
		seen = true
		minTTL = min(minTTL, ttl)
	})
	if !ok {
		return 0
	}
	if !seen {
		if m.h.rcode == rcodeNoError && m.h.an == 0 || m.h.rcode == rcodeNXDomain {
			minTTL = negativeTTL
		} else {
			return 0
		}
	}
	if minTTL == 0 {
		return 0
	}
	return time.Duration(minTTL) * time.Second
}

// ageAnswer counts an answer's TTLs down by age, or sets them to staleTTL.
func ageAnswer(msg []byte, m *message, age time.Duration, stale bool) {
	sec := uint32(age / time.Second)
	walkRecords(msg, m, func(o int, _ uint16, _ int) {
		ttl := binary.BigEndian.Uint32(msg[o:])
		switch {
		case stale:
			ttl = staleTTL
		case ttl > sec:
			ttl -= sec
		default:
			ttl = 1
		}
		binary.BigEndian.PutUint32(msg[o:], ttl)
	})
}

// fastResolve answers a query through the fast layer; it owns j from here on.
func (r *Resolver) fastResolve(j *job, limit int, to replier) bool {
	fc := r.fc
	key := cacheKey(j.msg, &j.m)
	qlen := j.m.q.end - j.m.q.start
	now := time.Now()
	fc.mu.Lock()
	fc.lastAsk = now
	if e := fc.entries[key]; e != nil {
		age := now.Sub(e.stored)
		if age < e.ttl+fc.staleFor {
			stale := age >= e.ttl
			e.hits++
			e.used = now
			refresh := stale || e.hits >= 2 && e.ttl-age <= max(e.ttl/10, 2*time.Second)
			_, flying := fc.flights[key]
			answer := append(make([]byte, 0, len(e.answer)), e.answer...)
			query, shard := append([]byte(nil), e.query...), e.shard
			fc.mu.Unlock()
			defer clear(query)
			if stale {
				r.stats.staleServed.Add(1)
			} else {
				r.stats.cacheHits.Add(1)
			}
			var am message
			if parse(answer, &am) == nil {
				ageAnswer(answer, &am, age, stale)
			}
			if refresh && !flying {
				r.stats.prefetches.Add(1)
				r.startFlight(key, query, shard, nil)
			}
			r.answer(j, limit, to, answer, nil)
			j.release()
			return true
		}
		fc.remove(key, e)
	}
	fc.mu.Unlock()
	j.query = prepareQuery(j.query[:0], j.msg, &j.m)
	shard := j.shard
	var sibling []byte
	var siblingKey string
	if t := siblingType(j.m.q.qtype); t != 0 && j.m.q.qclass == classINET {
		siblingKey = withType(key, t)
		sibling = queryWithType(j.query, qlen, t)
	}
	switch r.startFlight(key, j.query, shard, &waiter{j: j, limit: limit, to: to}) {
	case flightJoined:
		r.stats.coalesced.Add(1)
	case flightRefused:
		r.stats.busy.Add(1)
		j.release()
		return false
	}
	if sibling != nil && len(r.sem) < MaxInFlight/2 {
		fc.mu.Lock()
		e := fc.entries[siblingKey]
		_, flying := fc.flights[siblingKey]
		fresh := e != nil && now.Sub(e.stored) < e.ttl
		fc.mu.Unlock()
		if !fresh && !flying {
			r.stats.siblings.Add(1)
			r.startFlight(siblingKey, sibling, shard, nil)
		}
	}
	return true
}

func (fc *fastCache) remove(key string, e *entry) {
	delete(fc.entries, key)
	fc.bytes -= e.size()
	clear(e.answer)
	clear(e.query)
}

// store caches an answer (copied).
func (fc *fastCache) store(key string, query, answer []byte, ttl time.Duration, shard int) {
	now := time.Now()
	fc.mu.Lock()
	defer fc.mu.Unlock()
	hits := uint32(0)
	if old := fc.entries[key]; old != nil {
		hits = old.hits / 2
		fc.remove(key, old)
	}
	e := &entry{answer: append([]byte(nil), answer...), query: append([]byte(nil), query...), stored: now, used: now,
		ttl: ttl, hits: hits, shard: shard}
	for (len(fc.entries) >= fc.max || fc.bytes+e.size() > cacheBytes) && len(fc.entries) > 0 {
		fc.evictOne(now)
	}
	fc.entries[key] = e
	fc.bytes += e.size()
}

// evictOne drops the least recently used of a few entries (map order is random): an expired one first.
func (fc *fastCache) evictOne(now time.Time) {
	var victim string
	var ve *entry
	n := 0
	for k, e := range fc.entries {
		if now.Sub(e.stored) >= e.ttl+fc.staleFor {
			victim, ve = k, e
			break
		}
		if ve == nil || e.used.Before(ve.used) {
			victim, ve = k, e
		}
		if n++; n >= 8 {
			break
		}
	}
	if ve != nil {
		fc.remove(victim, ve)
	}
}

// flush zeroes and drops the cache.
func (fc *fastCache) flush() {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	for k, e := range fc.entries {
		fc.remove(k, e)
	}
}

// FlushCache drops every cached answer (for a profile or filter change the app wants applied to names, too).
func (r *Resolver) FlushCache() {
	if r.fc != nil {
		r.fc.flush()
	}
}

type flightResult int

const (
	flightStarted flightResult = iota
	flightJoined
	flightRefused
)

// startFlight joins the flight for key or starts one; w is nil for a background fetch (refresh, prefetch, sibling).
func (r *Resolver) startFlight(key string, query []byte, shard int, w *waiter) flightResult {
	fc := r.fc
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed.Load() {
		return flightRefused
	}
	fc.mu.Lock()
	if f := fc.flights[key]; f != nil {
		if w == nil {
			fc.mu.Unlock()
			return flightJoined
		}
		if len(f.waiters) < maxWaiters {
			f.waiters = append(f.waiters, *w)
			fc.mu.Unlock()
			return flightJoined
		}
		fc.mu.Unlock()
		return flightRefused
	}
	select {
	case r.sem <- struct{}{}:
	default:
		fc.mu.Unlock()
		return flightRefused
	}
	f := &flight{}
	if w != nil {
		f.waiters = append(f.waiters, *w)
	}
	fc.flights[key] = f
	fc.mu.Unlock()
	q := append([]byte(nil), query...)
	plain := w != nil // background fetches never use the plain fallback
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()
		defer clear(q)
		r.runFlight(key, q, shard, plain)
	}()
	return flightStarted
}

// runFlight asks the upstreams, caches a good answer and answers the flight's waiters.
func (r *Resolver) runFlight(key string, query []byte, shard int, plain bool) {
	var answer []byte
	var err error
	func() {
		defer func() {
			if v := recover(); v != nil {
				answer, err = nil, errNoUpstream
				r.faulted.Store(true)
				r.stats.faults.Add(1)
			}
		}()
		ctx, cancel := context.WithTimeout(r.ctx, exchangeTimeout)
		defer cancel()
		start := time.Now()
		answer, err = r.race(ctx, query, shard, plain)
		if err == nil {
			r.stats.latency.observe(time.Since(start))
			var am message
			if parse(answer, &am) == nil {
				if ttl := answerTTL(answer, &am); ttl > 0 {
					r.fc.store(key, query, answer, min(ttl, maxTTL*time.Second), shard)
				}
			}
		}
	}()
	r.fc.mu.Lock()
	f := r.fc.flights[key]
	delete(r.fc.flights, key)
	r.fc.mu.Unlock()
	if f != nil {
		for _, w := range f.waiters {
			var a []byte
			if err == nil {
				a = append(make([]byte, 0, len(answer)), answer...)
			}
			r.answerSafe(w.j, w.limit, w.to, a, err)
			w.j.release()
		}
	}
	clear(answer)
}

// raceResult is one upstream's answer in a race.
type raceResult struct {
	answer []byte
	err    error
	plain  bool
	index  int
}

// race asks the query's upstreams in parallel and returns the first good answer (owned by the caller). plain allows
// 标准's plain fallback.
func (r *Resolver) race(ctx context.Context, query []byte, shard int, plain bool) ([]byte, error) {
	var ups []Upstream
	var fb Upstream
	if len(r.cfg.Spread) > 1 {
		ups = []Upstream{r.cfg.Spread[shard]}
		if shard == 0 {
			fb = r.upstream().fallback
		}
	} else {
		slot := r.upstream()
		ups = append([]Upstream{slot.up}, r.cfg.Race...)
		fb = slot.fallback
	}
	if !plain {
		fb = nil
	}
	if len(ups) == 1 && (fb == nil || r.cfg.FallbackHedge <= 0) {
		a, err := ups[0].Exchange(ctx, query, nil)
		if err == nil && !goodAnswer(a) && fb != nil {
			err = errNoUpstream
		}
		if err != nil {
			r.stats.upstreamFailures.Add(1)
			if fb != nil && r.ctx.Err() == nil {
				clear(a)
				r.stats.fallback.Add(1)
				return fb.Exchange(ctx, query, nil)
			}
		}
		return a, err
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan raceResult, len(ups)+1)
	var mu sync.Mutex
	done := false
	launch := func(up Upstream, i int, plain bool) {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			a, err := up.Exchange(cctx, query, nil)
			mu.Lock()
			defer mu.Unlock()
			if done {
				clear(a)
				return
			}
			results <- raceResult{answer: a, err: err, plain: plain, index: i}
		}()
	}
	pending := 0
	var timers []*time.Timer
	defer func() {
		for _, t := range timers {
			t.Stop()
		}
	}()
	var hedge <-chan time.Time
	next := 1
	launch(ups[0], 0, false)
	pending++
	if len(ups) > 1 {
		if r.cfg.RaceHedge <= 0 {
			for ; next < len(ups); next++ {
				launch(ups[next], next, false)
				pending++
			}
		} else {
			t := time.NewTimer(r.cfg.RaceHedge)
			timers = append(timers, t)
			hedge = t.C
		}
	}
	var fbTimer <-chan time.Time
	fbStarted := false
	if fb != nil && r.cfg.FallbackHedge > 0 {
		t := time.NewTimer(r.cfg.FallbackHedge)
		timers = append(timers, t)
		fbTimer = t.C
	}
	startFallback := func() {
		if fb != nil && !fbStarted && r.ctx.Err() == nil {
			fbStarted = true
			r.stats.fallback.Add(1)
			launch(fb, -1, true)
			pending++
		}
	}
	var lastErr error = errNoUpstream
	var backup []byte // a SERVFAIL-like answer, used only if nothing better comes
	finish := func(a []byte, err error) ([]byte, error) {
		mu.Lock()
		done = true
		mu.Unlock()
		cancel()
		for {
			select {
			case res := <-results:
				clear(res.answer)
			default:
				return a, err
			}
		}
	}
	for {
		select {
		case <-hedge:
			hedge = nil
			for ; next < len(ups); next++ {
				launch(ups[next], next, false)
				pending++
			}
		case <-fbTimer:
			fbTimer = nil
			startFallback()
		case res := <-results:
			pending--
			if res.err == nil && goodAnswer(res.answer) {
				if res.index > 0 {
					r.stats.raceWins.Add(1)
				}
				clear(backup)
				return finish(res.answer, nil)
			}
			if !res.plain {
				r.stats.upstreamFailures.Add(1)
			}
			if res.err == nil && backup == nil {
				backup = res.answer
			} else {
				clear(res.answer)
				if res.err != nil {
					lastErr = res.err
				}
			}
			if pending == 0 {
				if hedge != nil {
					hedge = nil
					for ; next < len(ups); next++ {
						launch(ups[next], next, false)
						pending++
					}
					continue
				}
				if !fbStarted && fb != nil && r.ctx.Err() == nil {
					fbTimer = nil
					startFallback()
					continue
				}
				if backup != nil {
					return finish(backup, nil)
				}
				return finish(nil, lastErr)
			}
		case <-ctx.Done():
			clear(backup)
			return finish(nil, ctx.Err())
		}
	}
}

// goodAnswer reports an answer worth winning a race: a response whose RCODE is not SERVFAIL or REFUSED.
func goodAnswer(a []byte) bool {
	if len(a) < dnsHeaderLen || a[2]&0x80 == 0 {
		return false
	}
	rc := a[3] & 0x0f
	return rc != rcodeServFail && rc != 5
}

// sweep prefetches popular answers about to expire while the device is asking.
func (r *Resolver) sweep() {
	defer r.wg.Done()
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case now := <-t.C:
			r.sweepOnce(now)
		}
	}
}

func (r *Resolver) sweepOnce(now time.Time) {
	fc := r.fc
	type job struct {
		key   string
		query []byte
		shard int
	}
	var todo []job
	fc.mu.Lock()
	if now.Sub(fc.lastAsk) > sweepIdle {
		fc.mu.Unlock()
		return
	}
	for k, e := range fc.entries {
		age := now.Sub(e.stored)
		if age >= e.ttl+fc.staleFor {
			fc.remove(k, e)
			continue
		}
		if len(todo) < sweepMax && e.hits >= 2 && e.ttl-age <= sweepAhead && age < e.ttl+sweepEvery {
			if _, flying := fc.flights[k]; !flying {
				todo = append(todo, job{k, append([]byte(nil), e.query...), e.shard})
			}
		}
	}
	fc.mu.Unlock()
	for _, t := range todo {
		if len(r.sem) >= MaxInFlight/2 {
			return
		}
		r.stats.prefetches.Add(1)
		r.startFlight(t.key, t.query, t.shard, nil)
		clear(t.query)
	}
}
