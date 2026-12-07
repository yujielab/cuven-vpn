package resolver

import (
	"container/list"
	"encoding/binary"
	"sync"
	"time"
)

// The answer cache (Solomon push, dns; Config.DisableCache turns it off). It keeps the upstream's answers in memory
// only, bounded in entries and bytes, and replays them through the same answer path as a fresh answer, so the filter,
// 局域网重绑定防护 and the client's own ID and EDNS state apply on every hit. It relaxes I8's "no cache": names are
// kept, in memory only, until their TTL (plus the stale windows below) runs out, the upstream changes, or the
// resolver closes; evicted and cleared entries are zeroed.
//
//   - Fresh hits answer on the device with the TTLs counted down: no round trip through the tunnel.
//   - Prefetch: a hit in the last tenth of an entry's TTL refreshes it in the background, so a name in use never
//     expires.
//   - Serve-stale (RFC 8767): an entry expired for less than cacheStaleImmediate answers at once with cacheStaleTTL
//     and is refreshed in the background; when the upstream fails, an entry expired for less than
//     cacheStaleOnFailure answers instead of SERVFAIL.
const (
	cacheMaxEntries     = 4096
	cacheMaxBytes       = 4 << 20
	cacheMaxTTL         = 24 * time.Hour
	cacheNegMaxTTL      = 5 * time.Minute
	cacheStaleImmediate = 30 * time.Minute
	cacheStaleOnFailure = 24 * time.Hour
	cacheStaleTTL       = 30 // seconds, on a stale answer
	cacheMinTTL         = time.Second
)

// cacheState is what a lookup found.
type cacheState int

const (
	cacheMiss cacheState = iota
	cacheFresh
	cacheStale
)

type cacheEntry struct {
	key     string
	answer  []byte // the upstream's answer, ID 0, our EDNS record
	query   []byte // the prepared upstream query, for refreshes
	shard   int
	stored  time.Time
	ttl     time.Duration
	pending bool // a refresh is in flight
	elem    *list.Element
}

func (e *cacheEntry) size() int { return len(e.key) + len(e.answer) + len(e.query) + 96 }

type answerCache struct {
	now   func() time.Time
	mu    sync.Mutex
	m     map[string]*cacheEntry
	lru   list.List // front: most recently used
	bytes int
}

func newAnswerCache(now func() time.Time) *answerCache {
	if now == nil {
		now = time.Now
	}
	return &answerCache{now: now, m: map[string]*cacheEntry{}}
}

// cacheKey is the question as the upstream sees it: the question bytes with the name lowercased, the RD/AD/CD flags
// and the DO bit (what prepareQuery forwards).
func cacheKey(msg []byte, m *message) string {
	q := msg[m.q.start:m.q.end]
	b := make([]byte, 0, len(q)+3)
	for _, c := range q {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b = append(b, c)
	}
	flags := m.h.flags & 0x0130
	do := byte(0)
	if m.opt.present && m.opt.flags&0x8000 != 0 {
		do = 1
	}
	return string(append(b, byte(flags>>8), byte(flags), do))
}

// refreshJob is a background refresh the caller starts after a lookup.
type refreshJob struct {
	key   string
	query []byte
	shard int
}

// lookup returns a copy of key's answer with its TTLs counted down (or set to cacheStaleTTL when stale), and a
// refresh to start when the entry is near its end or stale. An entry past every window is dropped.
func (c *answerCache) lookup(key string) ([]byte, cacheState, *refreshJob) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	if e == nil {
		return nil, cacheMiss, nil
	}
	age := c.now().Sub(e.stored)
	state := cacheFresh
	switch {
	case age < e.ttl:
	case age < e.ttl+cacheStaleImmediate:
		state = cacheStale
	case age < e.ttl+cacheStaleOnFailure:
		return nil, cacheMiss, nil // kept for an upstream failure only
	default:
		c.remove(e)
		return nil, cacheMiss, nil
	}
	c.lru.MoveToFront(e.elem)
	out := append([]byte(nil), e.answer...)
	if state == cacheFresh {
		countDown(out, age)
	} else {
		setTTLs(out, cacheStaleTTL)
	}
	var job *refreshJob
	if !e.pending && (state == cacheStale || (e.ttl >= 10*time.Second && age > e.ttl-e.ttl/10)) {
		e.pending = true
		job = &refreshJob{key: key, query: append([]byte(nil), e.query...), shard: e.shard}
	}
	return out, state, job
}

// has reports whether key has an entry that a lookup would answer from (fresh or stale-immediate).
func (c *answerCache) has(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	return e != nil && c.now().Sub(e.stored) < e.ttl+cacheStaleImmediate
}

// stale returns key's answer for an upstream failure: an entry expired for less than cacheStaleOnFailure, its TTLs
// set to cacheStaleTTL.
func (c *answerCache) stale(key string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	if e == nil || c.now().Sub(e.stored) >= e.ttl+cacheStaleOnFailure {
		return nil
	}
	out := append([]byte(nil), e.answer...)
	setTTLs(out, cacheStaleTTL)
	return out
}

// done marks key's refresh finished (stored or not).
func (c *answerCache) done(key string) {
	c.mu.Lock()
	if e := c.m[key]; e != nil {
		e.pending = false
	}
	c.mu.Unlock()
}

// store keeps an upstream answer to query under key, when it may be cached: NOERROR with records, or a negative
// answer with an SOA (RFC 2308), not truncated.
func (c *answerCache) store(key string, answer, query []byte, shard int) {
	ttl, ok := cacheTTL(answer)
	if !ok || ttl < cacheMinTTL {
		return
	}
	e := &cacheEntry{key: key, answer: append([]byte(nil), answer...), query: append([]byte(nil), query...),
		shard: shard, ttl: ttl}
	c.mu.Lock()
	defer c.mu.Unlock()
	e.stored = c.now()
	if old := c.m[key]; old != nil {
		c.remove(old)
	}
	e.elem = c.lru.PushFront(e)
	c.m[key] = e
	c.bytes += e.size()
	for len(c.m) > cacheMaxEntries || c.bytes > cacheMaxBytes {
		c.remove(c.lru.Back().Value.(*cacheEntry))
	}
}

// remove drops e, zeroing its bytes; c.mu is held.
func (c *answerCache) remove(e *cacheEntry) {
	c.lru.Remove(e.elem)
	delete(c.m, e.key)
	c.bytes -= e.size()
	clear(e.answer)
	clear(e.query)
}

// clear drops every entry (the upstream changed, or the resolver closed).
func (c *answerCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.m {
		clear(e.answer)
		clear(e.query)
	}
	c.m = map[string]*cacheEntry{}
	c.lru.Init()
	c.bytes = 0
}

func (c *answerCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// eachRecord calls f with the offset of every resource record's TTL field and the record's type, in the answer,
// authority and additional sections. It reports false on a malformed message.
func eachRecord(msg []byte, f func(ttlOff int, typ uint16, rdata []byte)) bool {
	h, err := readHeader(msg)
	if err != nil {
		return false
	}
	off := dnsHeaderLen
	for range h.qd {
		if off, err = skipName(msg, off); err != nil || off+4 > len(msg) {
			return false
		}
		off += 4
	}
	for range int(h.an) + int(h.ns) + int(h.ar) {
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return false
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		if off+10+rdlen > len(msg) {
			return false
		}
		f(off+4, typ, msg[off+10:off+10+rdlen])
		off += 10 + rdlen
	}
	return true
}

// cacheTTL is how long an answer may be cached: the smallest TTL of its answer and authority records (capped at
// cacheMaxTTL), or for a negative answer the SOA's TTL and minimum, capped at cacheNegMaxTTL.
func cacheTTL(answer []byte) (time.Duration, bool) {
	h, err := readHeader(answer)
	if err != nil || h.truncated || (h.rcode != rcodeNoError && h.rcode != rcodeNXDomain) {
		return 0, false
	}
	minTTL := uint32(1<<32 - 1)
	n, i := 0, 0
	soa := false
	records := int(h.an) + int(h.ns)
	ok := eachRecord(answer, func(ttlOff int, typ uint16, rdata []byte) {
		i++
		if i > records || typ == typeOPT {
			return
		}
		ttl := binary.BigEndian.Uint32(answer[ttlOff:])
		if typ == typeSOA && i > int(h.an) {
			soa = true
			if len(rdata) >= 4 {
				ttl = min(ttl, binary.BigEndian.Uint32(rdata[len(rdata)-4:])) // MINIMUM is the SOA's last field
			}
		}
		minTTL = min(minTTL, ttl)
		n++
	})
	if !ok || n == 0 {
		return 0, false
	}
	ttl := time.Duration(minTTL) * time.Second
	if h.an == 0 || h.rcode == rcodeNXDomain {
		if !soa {
			return 0, false
		}
		return min(ttl, cacheNegMaxTTL), true
	}
	return min(ttl, cacheMaxTTL), true
}

// countDown subtracts age from every record's TTL (not OPT's), at least 0.
func countDown(msg []byte, age time.Duration) {
	sec := uint32(age / time.Second)
	eachRecord(msg, func(ttlOff int, typ uint16, _ []byte) {
		if typ == typeOPT {
			return
		}
		ttl := binary.BigEndian.Uint32(msg[ttlOff:])
		if ttl > sec {
			ttl -= sec
		} else {
			ttl = 0
		}
		binary.BigEndian.PutUint32(msg[ttlOff:], ttl)
	})
}

// setTTLs sets every record's TTL (not OPT's) to ttl.
func setTTLs(msg []byte, ttl uint32) {
	eachRecord(msg, func(ttlOff int, typ uint16, _ []byte) {
		if typ != typeOPT {
			binary.BigEndian.PutUint32(msg[ttlOff:], ttl)
		}
	})
}
