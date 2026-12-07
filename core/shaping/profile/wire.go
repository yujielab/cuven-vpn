package profile

import (
	"math/rand/v2"
	"sync/atomic"
)

// DefaultBudget is the share of a direction's bytes the wire policy may add as padding: above it, packets go out at
// their own size until the share falls back under it.
const (
	DefaultBudget     = 0.03
	DefaultDownBudget = 0.03
)

// NearFull is how close to the packet maximum a packet counts as bulk: such packets keep their size here (bulk
// throughput is never charged; the integration chains r17-fullpad's policy for them).
const NearFull = 128

// WirePolicy is a quic.PacketSizePolicy that draws each ack-eliciting 1-RTT packet's size from one direction of a
// profile, conditioned on being at least the packet's own size (and at most max). ACK-only packets keep their natural
// size, as browsers' do (padding them would also bypass congestion control). Safe for concurrent use.
type WirePolicy struct {
	s      sampler
	budget float64
	// padded and total are decayed byte counters (halved every decayEvery packets), so the budget follows recent
	// traffic rather than the connection's whole life.
	padded, total, packets atomic.Uint64
}

const decayEvery = 1 << 12

// NewWirePolicy returns a policy for dir ("up" for the client's packets, "down" for the relay's) of p, with the
// padding budget (0: DefaultBudget).
func NewWirePolicy(p *Profile, up bool, budget float64) *WirePolicy {
	d := p.Down
	if up {
		d = p.Up
	}
	if budget <= 0 {
		budget = DefaultBudget
		if !up {
			budget = DefaultDownBudget
		}
	}
	return &WirePolicy{s: newSampler(d.Sizes), budget: budget}
}

// PacketSize implements quic.PacketSizePolicy.
func (w *WirePolicy) PacketSize(size, max int, ackOnly bool) int {
	if ackOnly || size >= max-NearFull {
		w.account(size, 0)
		return size
	}
	if total := w.total.Load(); total > 64*1024 && float64(w.padded.Load()) > w.budget*float64(total) {
		w.account(size, 0)
		return size
	}
	target := w.s.draw(size, max, rand.Float64(), rand.Float64())
	w.account(target, target-size)
	return target
}

func (w *WirePolicy) account(wire, pad int) {
	w.total.Add(uint64(wire))
	if pad > 0 {
		w.padded.Add(uint64(pad))
	}
	if w.packets.Add(1)%decayEvery == 0 {
		w.total.Store(w.total.Load() / 2)
		w.padded.Store(w.padded.Load() / 2)
	}
}

// Overhead returns the decayed padding and total byte counts.
func (w *WirePolicy) Overhead() (padded, total uint64) { return w.padded.Load(), w.total.Load() }
