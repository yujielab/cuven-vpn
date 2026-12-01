package cuvenenroll

import (
	"container/list"
	"math"
	"net/netip"
	"sync"
	"time"
)

// The abuse limits of enrollment POSTs that passed the bearer check (§5.5),
// per relay process.
const (
	// Per IPv4 address or IPv6 /64.
	limitPerIPPerMinute = 6
	limitPerIPBurst     = 8
	// Per code.
	limitPerCodePerMinute = 20
	limitPerCodeBurst     = 20
	// Spawn-rate guard: all requests together.
	limitGlobalPerMinute = 120
	limitGlobalBurst     = 30
	// maxLimitedIPs bounds the per-IP table; the least recently used entry
	// is dropped first.
	maxLimitedIPs = 4096
)

// bucket is a token bucket: rate tokens per minute up to burst.
type bucket struct {
	tokens float64
	last   time.Time
}

// refill adds the tokens earned since the last refill.
func (b *bucket) refill(now time.Time, perMinute, burst float64) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(burst, b.tokens+elapsed.Minutes()*perMinute)
	}
	b.last = now
}

// wait returns how long until the bucket holds a token, or 0.
func (b *bucket) wait(perMinute float64) time.Duration {
	if b.tokens >= 1 {
		return 0
	}
	return time.Duration((1 - b.tokens) / perMinute * float64(time.Minute))
}

// ipEntry is one IP bucket in the LRU list.
type ipEntry struct {
	addr   netip.Addr
	bucket bucket
}

// limiter applies the abuse limits.
type limiter struct {
	now func() time.Time

	mu     sync.Mutex
	global bucket
	codes  map[[8]byte]*bucket
	ips    map[netip.Addr]*list.Element // Of *ipEntry.
	lru    *list.List                   // Most recently used first.
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{
		now:    now,
		global: bucket{tokens: limitGlobalBurst, last: now()},
		codes:  make(map[[8]byte]*bucket),
		ips:    make(map[netip.Addr]*list.Element),
		lru:    list.New(),
	}
}

// allow takes a token for one request from addr for the code kid. When a
// limit is reached it returns false and the time until a token is free, in
// whole seconds and at least one.
func (l *limiter) allow(addr netip.Addr, kid [8]byte) (retryAfter time.Duration, ok bool) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	ip := l.ipBucketLocked(ipBucket(addr), now)
	code := l.codes[kid]
	if code == nil {
		code = &bucket{tokens: limitPerCodeBurst, last: now}
		l.codes[kid] = code
	}
	ip.refill(now, limitPerIPPerMinute, limitPerIPBurst)
	code.refill(now, limitPerCodePerMinute, limitPerCodeBurst)
	l.global.refill(now, limitGlobalPerMinute, limitGlobalBurst)
	wait := max(ip.wait(limitPerIPPerMinute), code.wait(limitPerCodePerMinute), l.global.wait(limitGlobalPerMinute))
	if wait > 0 {
		return max(time.Second, time.Duration(math.Ceil(wait.Seconds()))*time.Second), false
	}
	ip.tokens--
	code.tokens--
	l.global.tokens--
	return 0, true
}

// ipBucketLocked returns the bucket of addr, creating it full and dropping the
// least recently used one when the table is full.
func (l *limiter) ipBucketLocked(addr netip.Addr, now time.Time) *bucket {
	if element := l.ips[addr]; element != nil {
		l.lru.MoveToFront(element)
		return &element.Value.(*ipEntry).bucket
	}
	if l.lru.Len() >= maxLimitedIPs {
		oldest := l.lru.Back()
		delete(l.ips, oldest.Value.(*ipEntry).addr)
		l.lru.Remove(oldest)
	}
	entry := &ipEntry{addr: addr, bucket: bucket{tokens: limitPerIPBurst, last: now}}
	l.ips[addr] = l.lru.PushFront(entry)
	return &entry.bucket
}

// retain drops the buckets of codes other than kids.
func (l *limiter) retain(kids [][8]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := make(map[[8]byte]bool, len(kids))
	for _, kid := range kids {
		keep[kid] = true
	}
	for kid := range l.codes {
		if !keep[kid] {
			delete(l.codes, kid)
		}
	}
}

// ipBucket returns the unit of the per-IP limit: an IPv4 address or an IPv6
// /64.
func ipBucket(addr netip.Addr) netip.Addr {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.Addr()
		}
	}
	return addr
}
