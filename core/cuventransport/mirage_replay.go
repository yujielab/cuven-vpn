package cuventransport

import (
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/mirage"
)

// DESIGN19 PROBE-A: a Mirage token is one-shot. A ClientHello whose client_random already passed verification is a
// replay (a prober that captured a device's hello and sends it again, from anywhere) and is routed as if it carried
// no token: to the decoy-only server in strict mode, or spliced to the origin on shape T's twin address, so what the
// replayer sees is the decoy or the origin, never the relay. The device itself never sends a client_random twice.
//
// Only hellos that verified enter the cache, so its size follows the devices' connection rate, not a prober's. An
// entry lives while its token could still verify: a token minted at minute m verifies until the end of minute
// m + Skew, so tokenLifetime covers 2·Skew + 1 minutes after the earliest acceptance, plus a minute for clock
// steps. Memory only; nothing is written anywhere. The relay has one cache, shared by the TCP port, the twin
// address, Mirage on the QUIC port and the QUIC port's DATAGRAM mark (-quic-datagram-mark; it keeps a cache of its
// own when Mirage on the QUIC port has already checked the hello), so a token seen on one is a replay on the others;
// QUIC adds one verified hello per marked connection, well within tokenCacheSize. Cost: a 2 MiB ring (65536 × 32 bytes) when Mirage or Twin is on, about 10 MiB of heap when full (measured).

const (
	tokenLifetime  = (2*mirage.Skew + 2) * time.Minute
	tokenCacheSize = 1 << 16 // 65536 verified hellos in tokenLifetime (about 180 per second): far beyond one relay's devices
)

// tokenCache remembers verified client_randoms for tokenLifetime. At capacity the oldest entry gives way: a replay of
// it would then pass, which needs more than tokenCacheSize verified hellos within tokenLifetime.
type tokenCache struct {
	mu    sync.Mutex
	seen  map[[mirage.RandomSize]byte]time.Time
	order [][mirage.RandomSize]byte // insertion order, oldest first (a ring of tokenCacheSize)
	head  int
	size  int
}

func newTokenCache() *tokenCache {
	return &tokenCache{seen: make(map[[mirage.RandomSize]byte]time.Time), order: make([][mirage.RandomSize]byte, tokenCacheSize)}
}

// first records random at now and reports whether it was not seen before within tokenLifetime.
func (c *tokenCache) first(random []byte, now time.Time) bool {
	if len(random) != mirage.RandomSize {
		return false
	}
	key := [mirage.RandomSize]byte(random)
	c.mu.Lock()
	defer c.mu.Unlock()
	// Expire from the oldest end.
	for c.size > 0 {
		oldest := c.order[c.head]
		at, ok := c.seen[oldest]
		if ok && now.Sub(at) < tokenLifetime {
			break
		}
		delete(c.seen, oldest)
		c.head = (c.head + 1) % len(c.order)
		c.size--
	}
	if at, ok := c.seen[key]; ok && now.Sub(at) < tokenLifetime {
		return false
	}
	if c.size == len(c.order) {
		delete(c.seen, c.order[c.head])
		c.head = (c.head + 1) % len(c.order)
		c.size--
	}
	c.order[(c.head+c.size)%len(c.order)] = key
	c.size++
	c.seen[key] = now
	return true
}
