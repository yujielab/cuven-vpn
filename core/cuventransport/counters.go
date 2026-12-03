package cuventransport

import (
	"net/http"
	"sync/atomic"
)

// RelayCounters are the relay's operator counters (DESIGN19 PROBE-E): totals since the relay started, in memory only,
// with no addresses, keys or timestamps, for the operator A/B procedure that relay features use instead of the app's
// 对比测试 (docs/roadmap/handoff/edge.md, "Operator A/B"). Nothing reads them but the operator's own endpoint
// (cuven-wg-relay -operator-counters, loopback only); nothing is logged or written.
type RelayCounters struct {
	// DecoyRequests counts requests the decoy answered (every unauthenticated request, on every carrier port).
	DecoyRequests atomic.Uint64
	// CarrierSessions counts authorized carrier sessions started (HTTPS/3 and TCP).
	CarrierSessions atomic.Uint64
	// MirageValid, MirageMisses and MirageReplays count ClientHellos with a valid token, without one (or invalid),
	// and with a token already seen (PROBE-A), on every port Mirage examines (the TCP port in compat or strict, the
	// twin address).
	MirageValid, MirageMisses, MirageReplays atomic.Uint64
	// TwinSplices counts connections spliced to the origin on shape T's twin address; TwinRefused those closed
	// because the splice bounds were reached.
	TwinSplices, TwinRefused atomic.Uint64
}

// Snapshot returns the counters by name, for the operator endpoint.
func (c *RelayCounters) Snapshot() map[string]uint64 {
	return map[string]uint64{
		"decoy_requests":   c.DecoyRequests.Load(),
		"carrier_sessions": c.CarrierSessions.Load(),
		"mirage_valid":     c.MirageValid.Load(),
		"mirage_misses":    c.MirageMisses.Load(),
		"mirage_replays":   c.MirageReplays.Load(),
		"twin_splices":     c.TwinSplices.Load(),
		"twin_refused":     c.TwinRefused.Load(),
	}
}

// add increments a counter of c when c is set.
func (c *RelayCounters) add(field func(*RelayCounters) *atomic.Uint64) {
	if c != nil {
		field(c).Add(1)
	}
}

// countDecoy wraps the decoy handler to count its requests.
func countDecoy(h http.Handler, c *RelayCounters) http.Handler {
	if c == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.DecoyRequests.Add(1)
		h.ServeHTTP(w, r)
	})
}
