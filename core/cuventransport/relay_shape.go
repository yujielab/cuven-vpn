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
	bytesPerSec int64            // 0: no wire-rate cap
	now         func() time.Time // the clock (time.Now; tests replace it)
	epoch       time.Time        // windows are measured from it with now().Sub, monotonic in production
}

var activeRelayShape atomic.Pointer[relayShape]

// SetRelayShaper installs s for sessions created afterwards, with a per
// session wire-rate cap of maxMbps (0: none); nil removes it. Relay
// operators turn it on with -shape (off by default).
func SetRelayShaper(s RelayShaper, maxMbps int) { setRelayShaper(s, maxMbps, time.Now) }

func setRelayShaper(s RelayShaper, maxMbps int, now func() time.Time) {
	if s == nil {
		activeRelayShape.Store(nil)
		return
	}
	activeRelayShape.Store(&relayShape{shaper: s, bytesPerSec: int64(max(maxMbps, 0)) * 1_000_000 / 8, now: now, epoch: now()})
}

// RelayShapeAvailable reports whether this relay can grant shp.
func RelayShapeAvailable() bool { return activeRelayShape.Load() != nil }

// shpBit is NegShp's bit in a granted set (a NegSet once WP-NEG lands).
const shpBit = uint64(1) << NegShp

// relaySessionPolicy returns the downstream policy of a session whose
// granted negotiation bits are granted, or nil (default padding) unless shp
// was granted and the relay has a shaper: the one place the precondition is
// checked. The session setup (WP-NEG's runSession hook) calls it.
func relaySessionPolicy(granted uint64) SizePolicy {
	rs := activeRelayShape.Load()
	if rs == nil || granted&shpBit == 0 {
		return nil
	}
	p := rs.shaper.NewSession()
	if p == nil {
		return nil
	}
	if rs.bytesPerSec == 0 {
		return p
	}
	return &rateGated{inner: p, shape: rs}
}

// rateGated sends exactly default padding while the session's downstream
// wire rate over the current one-second window is above the cap (U6: "a
// session above the wire-rate cap gets identity"). The switch reads only
// past wire sizes and send times, never a true length, so the channel's
// guarantee for sizes together with send times still holds. Cap and clock
// come from the shared relayShape, keeping the per-session part small.
type rateGated struct {
	inner SizePolicy
	shape *relayShape

	mu     sync.Mutex
	window int64 // start of the current window, nanoseconds since shape.epoch
	bytes  int64
	prev   int64 // bytes of the previous full window
}

func (g *rateGated) TargetSize(direction Direction, kind Kind, minWire, maxWire int) int {
	now := int64(g.shape.now().Sub(g.shape.epoch))
	g.mu.Lock()
	switch elapsed := now - g.window; {
	case elapsed < -int64(time.Second) || elapsed >= int64(2*time.Second):
		// A small negative elapsed time is a sender that read the clock just
		// before another opened the window; it counts in the current window.
		// Only a real backward step (over a second) restarts.
		g.window, g.bytes, g.prev = now, 0, 0
	case elapsed >= int64(time.Second):
		g.window, g.prev, g.bytes = g.window+int64(time.Second), g.bytes, 0
	}
	over := g.bytes > g.shape.bytesPerSec || g.prev > g.shape.bytesPerSec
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
