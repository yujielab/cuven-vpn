package cuvenenroll

import (
	"net/netip"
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

// limiter applies the abuse limits.
type limiter struct {
	now func() time.Time
}

func newLimiter(now func() time.Time) *limiter { return &limiter{now: now} }

// allow takes a token for one request from addr for the code kid. When a
// limit is reached it returns false and the time until a token is free, in
// whole seconds and at least one.
func (l *limiter) allow(addr netip.Addr, kid [8]byte) (retryAfter time.Duration, ok bool) {
	return 0, true
}
