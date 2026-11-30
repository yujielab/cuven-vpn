package cuventransport

import "time"

const (
	replayCapacity     = 65536   // Legacy ring of recent version 1 and 2 nonces.
	freshNonceCapacity = 1 << 16 // Nonces per generation of the time-bucketed cache.
	freshNonceKeySize  = 16
)

type freshNonceKey [freshNonceKeySize]byte

// freshnessCache remembers the nonces of authenticated version 3 envelopes
// for longer than such an envelope stays fresh. Envelopes are fresh for
// MaxClockSkew on either side of their timestamp, so a replay is accepted by
// the timestamp check for at most 2*MaxClockSkew after the original arrived.
// The cache keeps two generations and rotates them every period of
// 2*MaxClockSkew, which retains every nonce for more than one period. A full
// generation rejects new nonces until it rotates, so the cache fails closed.
type freshnessCache struct {
	period   time.Duration
	limit    int
	started  time.Time
	current  map[freshNonceKey]struct{}
	previous map[freshNonceKey]struct{}
}

func newFreshnessCache(limit int) *freshnessCache {
	return &freshnessCache{
		period:   2 * MaxClockSkew,
		limit:    limit,
		current:  make(map[freshNonceKey]struct{}),
		previous: make(map[freshNonceKey]struct{}),
	}
}

// add records nonce and reports whether it was new and could be stored.
func (c *freshnessCache) add(now time.Time, nonce []byte) bool {
	c.rotate(now)
	key := freshNonceKey(nonce[:freshNonceKeySize])
	if _, ok := c.current[key]; ok {
		return false
	}
	if _, ok := c.previous[key]; ok {
		return false
	}
	if len(c.current) >= c.limit {
		return false
	}
	c.current[key] = struct{}{}
	return true
}

func (c *freshnessCache) rotate(now time.Time) {
	if c.started.IsZero() {
		c.started = now
		return
	}
	elapsed := now.Sub(c.started)
	if elapsed < c.period {
		return
	}
	if elapsed >= 2*c.period {
		clear(c.previous)
	} else {
		c.previous, c.current = c.current, c.previous
	}
	clear(c.current)
	c.started = now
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
