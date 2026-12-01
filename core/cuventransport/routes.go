package cuventransport

import (
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// RouteHandler serves the relay's own endpoints other than the carriers, such
// as device enrollment. ServeRoute decides from the request line and headers
// alone, before reading the body, and returns false to leave the request to
// the decoy.
type RouteHandler interface {
	ServeRoute(w http.ResponseWriter, r *http.Request) bool
}

// HoldConnection marks the connection carrying r as busy with a relay
// endpoint: until release is called or max (at most 10 s) passes, the
// pre-auth rules neither close nor evict it. ok is false when this
// connection's IP bucket already holds one, or the relay holds 8; the caller
// then answers 503. QUIC and the TCP port count their holds separately. A
// request on no relay connection is never refused.
func HoldConnection(r *http.Request, max time.Duration) (release func(), ok bool) {
	if slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot); slot != nil {
		return slot.hold(time.Now(), max)
	}
	if state, _ := r.Context().Value(h2ConnKey{}).(*h2ConnState); state != nil && state.slot != nil {
		return state.slot.hold(time.Now(), max)
	}
	return func() {}, true
}

// The bounds of HoldConnection, per transport.
const (
	maxHoldDuration  = 10 * time.Second
	maxHeldPerBucket = 1
	maxHeldTotal     = 8
)

// holdCounts counts the held connections of one transport's admission, whose
// mutex guards it.
type holdCounts struct {
	perBucket map[netip.Addr]int
	total     int
}

func newHoldCounts() holdCounts { return holdCounts{perBucket: make(map[netip.Addr]int)} }

// connHold is the HoldConnection state of one connection, guarded by the
// mutex of its admission.
type connHold struct {
	until  time.Time  // Zero while not held.
	bucket netip.Addr // The IP bucket the hold counts in.
	seq    uint64     // Numbers the holds.
}

// heldLocked reports whether the hold keeps the connection at now.
func (h *connHold) heldLocked(now time.Time) bool {
	return !h.until.IsZero() && now.Before(h.until)
}

// startLocked holds the connection in bucket for d (0 < d ≤ maxHoldDuration).
// It fails when the connection is held already, its bucket holds
// maxHeldPerBucket or the transport holds maxHeldTotal. The caller holds mu,
// the admission's mutex; release takes it.
func (h *connHold) startLocked(mu *sync.Mutex, counts *holdCounts, bucket netip.Addr, now time.Time,
	d time.Duration) (release func(), ok bool) {
	if !h.until.IsZero() || counts.perBucket[bucket] >= maxHeldPerBucket || counts.total >= maxHeldTotal {
		return nil, false
	}
	h.seq++
	seq := h.seq
	h.until, h.bucket = now.Add(d), bucket
	counts.perBucket[bucket]++
	counts.total++
	var timer *time.Timer // Set under mu, so release reads it after.
	release = sync.OnceFunc(func() {
		mu.Lock()
		defer mu.Unlock()
		timer.Stop()
		if h.seq == seq {
			h.endLocked(counts)
		}
	})
	timer = time.AfterFunc(d, release)
	return release, true
}

// endLocked ends the hold, if any.
func (h *connHold) endLocked(counts *holdCounts) {
	if h.until.IsZero() {
		return
	}
	decrement(counts.perBucket, h.bucket)
	counts.total--
	h.until = time.Time{}
}
