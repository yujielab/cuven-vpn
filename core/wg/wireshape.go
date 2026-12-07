package wg

import "sync/atomic"

// DESIGN14 P5a (X6), the client half of 「wire-shaping」 (实验性, off by default): with it on, the HTTP/3 carrier's
// quic-go pads every ack-eliciting 1-RTT packet it sends alone in a datagram to a wire target
// (cuventransport.WirePolicy), so packets that carry several envelopes, or stream data, no longer show sizes between
// the envelope buckets. Upstream only: downstream shaping needs the relay to do the same (NEG bit wsh), which no relay
// offers yet. The TCP carrier is unchanged (its records are P5b's).

var wireShaping atomic.Bool

// 2026-12 Solomon push: wire shaping is on by default, drawing packet sizes from the flow profile
// (shaping/profile.WirePolicy) rather than the fixed ladder of cuventransport.WirePolicy.
func init() { wireShaping.Store(true) }

// SetWireShaping turns wire shaping on or off for HTTP/3 carriers dialled afterwards.
func SetWireShaping(on bool) { wireShaping.Store(on) }

// WireShaping reports whether HTTP/3 carriers dialled now shape their packets.
func WireShaping() bool { return wireShaping.Load() }
