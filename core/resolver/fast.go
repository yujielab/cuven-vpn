package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Resolution speed on top of the answer cache and coalescing (r17-dnsfast):
//
//   - The parallel race (Config.Race): the upstream in use and the Race upstreams (further connections to the same
//     provider, or further providers) are asked at once, RaceHedge apart; the first good answer wins (SERVFAIL and
//     REFUSED never win while another may still answer), the others are cancelled and their answers zeroed. It is
//     the hedged-request technique for tail latency: one stalled HTTP/2 connection or provider no longer holds a
//     query. Never with 分散解析: each registrable domain keeps to its one provider. The plain fallback is not part
//     of the race; it stays behind every encrypted upstream as before.
//   - Happy eyeballs (Config.Siblings): a missed A or AAAA question also fetches the other family, as a coalescing
//     leader, so the stub's second question (RFC 8305 asks both at once or 50 ms apart) joins that exchange or hits
//     the cache instead of making a round trip of its own.
//
// Neither sends a client subnet: every query is prepareQuery's (ID 0, our EDNS record, no ECS).

var errRaceLost = errors.New("resolver: every raced upstream failed")

// raceUpstream asks the resolver's upstream in use and its Race upstreams in parallel.
type raceUpstream struct {
	r *Resolver
}

type raceResult struct {
	answer []byte
	err    error
	index  int
}

// goodAnswer reports an answer worth winning a race: a response whose RCODE is neither SERVFAIL nor REFUSED.
func goodAnswer(a []byte) bool {
	if len(a) < dnsHeaderLen || a[2]&0x80 == 0 {
		return false
	}
	rc := a[3] & 0x0f
	return rc != rcodeServFail && rc != 5
}

func (u *raceUpstream) Exchange(ctx context.Context, query, buf []byte) ([]byte, error) {
	r := u.r
	ups := make([]Upstream, 0, 1+len(r.cfg.Race))
	ups = append(ups, r.upstream().up)
	ups = append(ups, r.cfg.Race...)
	if r.cfg.ColdPlain && ctx.Value(clientQueryKey{}) != nil {
		// 标准's plain fallback, inside the tunnel, joins a client's query while no encrypted connection is warm:
		// it answers in one round trip where a cold DoH connection needs three (TCP, TLS, query).
		if fb := r.upstream().fallback; fb != nil && !warm(ups) {
			r.stats.coldPlain.Add(1)
			ups = append(ups, fb)
		}
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan raceResult, len(ups))
	// A losing upstream may still be reading its query after the race returned and the caller reused its buffer
	// (a pooled job's): the race asks with a copy of its own, zeroed by the last goroutine to finish.
	own := append([]byte(nil), query...)
	var mu sync.Mutex
	done := false
	running := 0
	launch := func(i int) {
		up := ups[i]
		mu.Lock()
		running++
		mu.Unlock()
		go func() {
			a, err := up.Exchange(cctx, own, nil)
			mu.Lock()
			defer mu.Unlock()
			if running--; running == 0 && done {
				clear(own)
			}
			if done {
				clear(a)
				return
			}
			results <- raceResult{answer: a, err: err, index: i}
		}()
	}
	launch(0)
	pending, next := 1, 1
	var hedge <-chan time.Time
	if r.cfg.RaceHedge > 0 {
		t := time.NewTimer(r.cfg.RaceHedge)
		defer t.Stop()
		hedge = t.C
	} else {
		for ; next < len(ups); next++ {
			launch(next)
			pending++
		}
	}
	finish := func(a []byte, err error) ([]byte, error) {
		mu.Lock()
		done = true
		if running == 0 {
			clear(own)
		}
		mu.Unlock()
		cancel()
		for {
			select {
			case res := <-results:
				clear(res.answer)
			default:
				if err == nil && buf != nil {
					out := append(buf[:0], a...)
					clear(a)
					return out, nil
				}
				return a, err
			}
		}
	}
	var backup []byte
	var lastErr error = errRaceLost
	for {
		select {
		case <-hedge:
			hedge = nil
			for ; next < len(ups); next++ {
				launch(next)
				pending++
			}
		case res := <-results:
			pending--
			if res.err == nil && goodAnswer(res.answer) {
				if res.index > 0 {
					r.stats.raceWins.Add(1)
				}
				clear(backup)
				return finish(res.answer, nil)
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
				if next < len(ups) {
					hedge = nil
					for ; next < len(ups); next++ {
						launch(next)
						pending++
					}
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

// clientQueryKey marks the context of a client's own query (not a refresh, a prefetch or a sibling fetch).
type clientQueryKey struct{}

// warm reports whether any of ups would answer without dialing. An upstream that cannot tell counts as warm.
func warm(ups []Upstream) bool {
	for _, up := range ups {
		w, ok := up.(Warmer)
		if !ok || w.Warm() {
			return true
		}
	}
	return false
}

// siblingType returns the other address family's question type, or 0.
func siblingType(t uint16) uint16 {
	switch t {
	case typeA:
		return typeAAAA
	case typeAAAA:
		return typeA
	}
	return 0
}

// sibling fetches the other address family of j's missed A or AAAA question in the background, as a coalescing
// leader, unless it is cached or already in flight. j has been parsed; its name slot may be zeroed.
func (r *Resolver) sibling(j *job) {
	t := siblingType(j.m.q.qtype)
	if t == 0 || j.m.q.qclass != classINET || r.cache == nil || len(r.sem) >= MaxInFlight/2 {
		return
	}
	qlen := j.m.q.end - j.m.q.start
	key := []byte(j.key)
	n := len(key) - 3 - 4 // cacheKey: question bytes, then flags (2) and DO (1)
	binary.BigEndian.PutUint16(key[n:], t)
	skey := string(key)
	if r.cache.has(skey) {
		return
	}
	r.mu.RLock()
	if r.closed.Load() {
		r.mu.RUnlock()
		return
	}
	r.inflightMu.Lock()
	if r.inflight == nil {
		r.inflight = map[string][]waiter{}
	}
	if _, ok := r.inflight[skey]; ok {
		r.inflightMu.Unlock()
		r.mu.RUnlock()
		return
	}
	select {
	case r.sem <- struct{}{}:
	default:
		r.inflightMu.Unlock()
		r.mu.RUnlock()
		return
	}
	r.inflight[skey] = nil
	r.inflightMu.Unlock()
	r.wg.Add(1)
	r.mu.RUnlock()
	s := jobs.Get().(*job)
	s.key, s.lead, s.shard = skey, true, j.shard
	s.query = prepareQuery(s.query[:0], j.msg, &j.m)
	binary.BigEndian.PutUint16(s.query[dnsHeaderLen+qlen-4:], t)
	r.stats.siblings.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()
		defer s.release()
		var answer []byte
		var err error
		func() {
			defer r.recoverFault()
			ctx, cancel := context.WithTimeout(r.ctx, exchangeTimeout)
			defer cancel()
			answer, err = r.upstreamForShard(s.shard).Exchange(ctx, s.query, nil)
			if err != nil {
				r.stats.upstreamFailures.Add(1)
				return
			}
			var qm, am message
			if parse(s.query, &qm) == nil && parse(answer, &am) == nil && sameQuestion(s.query, &qm, answer, &am) {
				r.cache.store(s.key, answer, s.query, s.shard)
			}
			qm.q.name.wipe()
			am.q.name.wipe()
		}()
		// A client that asked meanwhile joined this exchange: it gets the answer now. Without an answer it gets
		// the failure: its own query's retry finds no flight and goes upstream.
		r.answerWaiters(s, answer, err)
		clear(answer)
	}()
}

// upstreamForShard is upstreamFor by 分散解析 index.
func (r *Resolver) upstreamForShard(shard int) Upstream {
	if len(r.cfg.Spread) > 1 {
		return r.cfg.Spread[shard]
	}
	if r.racer != nil {
		return r.racer
	}
	return r.upstream().up
}
