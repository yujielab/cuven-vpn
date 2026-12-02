package cuventransport

import (
	"sync"
	"sync/atomic"
	"time"
)

// RelayShaper makes the downstream size policy of one session granted
// DESIGN12-U6 (NEG bit shp): the relay runs the provable size channel on
// its own envelopes. The relay command installs one with SetRelayShaper when
// started with -shape (cmd/cuven-wg-relay/flags_shape.go, which supplies the
// channel from core/shaping/channel; this package cannot import it).
type RelayShaper interface {
	NewSession() SizePolicy
}

type relayShape struct {
	shaper      RelayShaper
	bytesPerSec int64 // 0: no wire-rate cap
}

var activeRelayShape atomic.Pointer[relayShape]

// SetRelayShaper installs s for sessions created afterwards, with a per
// session wire-rate cap of maxMbps (0: none); nil removes it. Relay
// operators turn it on with -shape (off by default).
func SetRelayShaper(s RelayShaper, maxMbps int) {
	if s == nil {
		activeRelayShape.Store(nil)
		return
	}
	activeRelayShape.Store(&relayShape{shaper: s, bytesPerSec: int64(max(maxMbps, 0)) * 1_000_000 / 8})
}

// RelayShapeAvailable reports whether this relay can grant shp.
func RelayShapeAvailable() bool { return activeRelayShape.Load() != nil }

// relaySessionPolicy returns the downstream policy of a session that was
// granted shp, or nil (default padding) when the relay has no shaper. The
// hook in the session setup (relay.go, WP-NEG) calls it only after the grant.
func relaySessionPolicy(now func() time.Time) SizePolicy {
	rs := activeRelayShape.Load()
	if rs == nil {
		return nil
	}
	p := rs.shaper.NewSession()
	if p == nil {
		return nil
	}
	if rs.bytesPerSec == 0 {
		return p
	}
	if now == nil {
		now = time.Now
	}
	return &rateGated{inner: p, cap: rs.bytesPerSec, now: now}
}

// rateGated sends exactly default padding while the session's downstream
// wire rate over the current one-second window is above the cap (U6: "a
// session above the wire-rate cap gets identity"). The switch reads only
// past wire sizes and send times, never a true length, so the channel's
// guarantee for sizes together with send times still holds.
type rateGated struct {
	inner SizePolicy
	cap   int64
	now   func() time.Time

	mu     sync.Mutex
	window time.Time
	bytes  int64
	prev   int64 // bytes of the previous full window
}

func (g *rateGated) TargetSize(direction Direction, kind Kind, minWire, maxWire int) int {
	now := g.now()
	g.mu.Lock()
	switch elapsed := now.Sub(g.window); {
	case elapsed >= 2*time.Second:
		g.window, g.bytes, g.prev = now, 0, 0
	case elapsed >= time.Second:
		g.window, g.prev, g.bytes = g.window.Add(time.Second), g.bytes, 0
	}
	over := g.bytes > g.cap || g.prev > g.cap
	g.mu.Unlock()
	var size int
	if over {
		size = DefaultSizePolicy().TargetSize(direction, kind, minWire, maxWire)
	} else {
		size = g.inner.TargetSize(direction, kind, minWire, maxWire)
	}
	g.mu.Lock()
	g.bytes += int64(clampWire(size, minWire, maxWire))
	g.mu.Unlock()
	return size
}
