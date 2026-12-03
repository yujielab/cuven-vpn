package cuventransport

import (
	"hash/maphash"
	"net/netip"
	"time"
)

const (
	replayCapacity     = 65536   // Each legacy ring of recent version 1 and 2 nonces.
	freshNonceCapacity = 1 << 16 // Nonces per generation of the time-bucketed cache.
	freshNonceKeySize  = 16

	// freshNoncePeriod is the shortest time a nonce stays in a
	// freshnessCache, on the monotonic and on the wall clock. Timestamps
	// have whole-second resolution, so an envelope accepted at local time A
	// stays fresh until just before A + 2*MaxClockSkew + 1 s. The second
	// extra second is margin.
	freshNoncePeriod = 2*MaxClockSkew + 2*time.Second
	// freshNonceMaxHold bounds how much longer than freshNoncePeriod a
	// generation is kept after the wall clock was set back. A larger step
	// back only revives envelopes that were accepted while the local clock
	// was more than MaxClockSkew away from the corrected time.
	freshNonceMaxHold = 2 * MaxClockSkew
)

type freshNonceKey [freshNonceKeySize]byte

// freshnessCache remembers the nonces of authenticated version 3 envelopes
// for longer than such an envelope stays fresh, so a recorded envelope is
// rejected for as long as its timestamp would be accepted.
//
// The cache keeps two generations. The current one becomes the previous one
// at least every freshNoncePeriod, and a generation is dropped only when its
// newest nonce is freshNoncePeriod old on both the monotonic and the wall
// clock. Freshness is judged on the wall clock, so if that clock is set back,
// the old generation is kept until the wall clock catches up again, for at
// most freshNonceMaxHold more. A full current generation rejects new nonces
// until it can rotate, so the cache fails closed.
type freshnessCache struct {
	period   time.Duration
	maxHold  time.Duration
	limit    int
	wall     func(time.Time) time.Time // Tests simulate wall-clock steps.
	current  nonceGeneration
	previous nonceGeneration
}

type nonceGeneration struct {
	nonces  map[freshNonceKey]struct{}
	started time.Time // When the generation became current.
	newest  time.Time // Monotonic time of the latest insertion.
	// newestWall is the latest wall-clock time of any insertion. After a
	// step back it is later than the wall time of the latest insertion.
	newestWall time.Time
}

func newFreshnessCache(limit int) *freshnessCache {
	return &freshnessCache{
		period:   freshNoncePeriod,
		maxHold:  freshNonceMaxHold,
		limit:    limit,
		wall:     func(t time.Time) time.Time { return t.Round(0) },
		current:  nonceGeneration{nonces: make(map[freshNonceKey]struct{})},
		previous: nonceGeneration{nonces: make(map[freshNonceKey]struct{})},
	}
}

// add records nonce and reports whether it was new and could be stored.
func (c *freshnessCache) add(now time.Time, nonce []byte) bool {
	c.rotate(now)
	key := freshNonceKey(nonce[:freshNonceKeySize])
	if c.holds(key) || len(c.current.nonces) >= c.limit {
		return false
	}
	c.current.nonces[key] = struct{}{}
	c.current.newest = now
	if wall := c.wall(now); wall.After(c.current.newestWall) {
		c.current.newestWall = wall
	}
	return true
}

// contains reports whether nonce is remembered, without recording it.
func (c *freshnessCache) contains(now time.Time, nonce []byte) bool {
	c.rotate(now)
	return c.holds(freshNonceKey(nonce[:freshNonceKeySize]))
}

func (c *freshnessCache) holds(key freshNonceKey) bool {
	if _, ok := c.current.nonces[key]; ok {
		return true
	}
	_, ok := c.previous.nonces[key]
	return ok
}

func (c *freshnessCache) rotate(now time.Time) {
	if c.current.started.IsZero() {
		c.current.started = now
		return
	}
	if now.Sub(c.current.started) < c.period || !c.expired(now, &c.previous) {
		return
	}
	if c.expired(now, &c.current) {
		clear(c.current.nonces)
	}
	clear(c.previous.nonces)
	c.previous, c.current = c.current, c.previous
	c.current.started = now
	c.current.newest, c.current.newestWall = time.Time{}, time.Time{}
}

// expired reports whether every nonce of g may be forgotten.
func (c *freshnessCache) expired(now time.Time, g *nonceGeneration) bool {
	if len(g.nonces) == 0 {
		return true
	}
	age := now.Sub(g.newest)
	return age >= c.period+c.maxHold || (age >= c.period && c.wall(now).Sub(g.newestWall) >= c.period)
}

type packetNonce [headerSize - nonceStart]byte

// replayCache covers the most recent authenticated nonces of version 1 and 2
// envelopes, which carry no timestamp, across all source addresses.
// WireGuard independently enforces end-to-end replay checks for data.
type replayCache struct {
	ring []packetNonce
	seen map[packetNonce]struct{}
	next int
}

func newReplayCache(capacity int) *replayCache {
	return &replayCache{
		ring: make([]packetNonce, 0, capacity),
		seen: make(map[packetNonce]struct{}, capacity),
	}
}

func (r *replayCache) add(nonce []byte) bool {
	key := packetNonce(nonce)
	if _, duplicate := r.seen[key]; duplicate {
		return false
	}
	if len(r.ring) == cap(r.ring) {
		delete(r.seen, r.ring[r.next])
		r.ring[r.next] = key
		r.next = (r.next + 1) % len(r.ring)
	} else {
		r.ring = append(r.ring, key)
	}
	r.seen[key] = struct{}{}
	return true
}

// sourceLimit is one level of a sourceLimiter, in events per second.
type sourceLimit struct {
	rate, burst float64
}

// sourceLimiter rate-limits events by their source address at three levels:
// each IPv4 address or IPv6 /64, each IPv4 /24 or IPv6 /48, and all sources
// together. An event is allowed only when every level has a token, and a
// refusal takes no token from any level, so a source that exhausts its own
// allowance does not use up the shared ones. Source prefixes hash into fixed
// tables under a random seed: memory stays bounded however many addresses
// send, and prefixes that share a bucket are limited together, never less.
// It is not safe for concurrent use.
type sourceLimiter struct {
	seed         maphash.Seed
	narrowLimit  sourceLimit
	wideLimit    sourceLimit
	globalLimit  sourceLimit
	narrow, wide []tokenBucket
	global       tokenBucket
}

const sourceLimiterBuckets = 4096

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func newSourceLimiter(narrow, wide, global sourceLimit) *sourceLimiter {
	return &sourceLimiter{
		seed:        maphash.MakeSeed(),
		narrowLimit: narrow,
		wideLimit:   wide,
		globalLimit: global,
		narrow:      make([]tokenBucket, sourceLimiterBuckets),
		wide:        make([]tokenBucket, sourceLimiterBuckets),
	}
}

// allow takes one token per level for addr, and globalCost tokens from the
// shared level, if all of them are available.
func (l *sourceLimiter) allow(now time.Time, addr netip.Addr, globalCost float64) bool {
	narrow := &l.narrow[l.slot(ipBucket(addr))]
	wide := &l.wide[l.slot(widePrefix(addr))]
	if narrow.fill(now, l.narrowLimit) < 1 || wide.fill(now, l.wideLimit) < 1 ||
		l.global.fill(now, l.globalLimit) < globalCost {
		return false
	}
	narrow.tokens--
	wide.tokens--
	l.global.tokens -= globalCost
	return true
}

func (l *sourceLimiter) slot(prefix netip.Addr) uint64 {
	bytes := prefix.As16()
	return maphash.Bytes(l.seed, bytes[:]) % sourceLimiterBuckets
}

// fill adds the tokens earned since the last call and returns the balance.
// A bucket that has never been used starts full.
func (b *tokenBucket) fill(now time.Time, limit sourceLimit) float64 {
	if b.last.IsZero() {
		b.tokens = limit.burst
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(limit.burst, b.tokens+elapsed.Seconds()*limit.rate)
	}
	if b.last.IsZero() || now.After(b.last) {
		b.last = now
	}
	return b.tokens
}

// widePrefix is the aggregate unit of source limits: an IPv4 /24 or an IPv6
// /48, the usual size of a site or customer allocation.
func widePrefix(addr netip.Addr) netip.Addr {
	addr = addr.Unmap().WithZone("")
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return addr
	}
	return prefix.Addr()
}
