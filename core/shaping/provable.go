package shaping

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
	"github.com/yujielab/cuven-vpn/core/shaping/meter"
)

// Provable is DESIGN12-U1, 「报文大小整形」 v2: the default bucket draw
// post-processed by the provable channel (core/shaping/channel), with the
// U10 length-privacy meter counting this tunnel's own envelopes. It is a
// cuventransport.SizePolicy for one tunnel and safe for concurrent use.
//
// The meter reads the true length here, after the channel has chosen; the
// channel itself never sees it.
type Provable struct {
	policy *channel.Policy
	module bool
	meters [2]meter.Meter
}

var _ cuventransport.SizePolicy = (*Provable)(nil)

// activeChannel holds the tables a shaper module supplied (UseChannel).
var activeChannel atomic.Pointer[channel.File]

// UseChannel makes the channel file data (a shaper module's channel.cvch)
// the tables NewProvable uses; nil restores the built-in tables. It returns
// an error, and changes nothing, when data fails the structural checks,
// which are the channel's whole safety proof.
func UseChannel(data []byte) error {
	if data == nil {
		activeChannel.Store(nil)
		return nil
	}
	f, err := channel.Parse(data)
	if err != nil {
		return err
	}
	activeChannel.Store(f)
	return nil
}

// builtinChannel loads the built-in tables; tests replace it to check that a
// failing built-in fails NewProvable (fail closed).
var builtinChannel = channel.Builtin

// NewProvable returns a policy over the module's tables if UseChannel set
// any, else the built-in ones. It fails only if the built-in tables fail
// their checks (memory corruption or a broken build); the caller then
// follows SPEC11 (opt-in: fail the connection).
func NewProvable() (*Provable, error) {
	f, module := activeChannel.Load(), true
	if f == nil {
		var err error
		if f, _, err = builtinChannel(); err != nil {
			return nil, err
		}
		module = false
	}
	p, err := channel.New(f)
	if err != nil {
		return nil, err
	}
	p.SetFloor(true) // W1's bound: never below BucketFloor, never unpadded with room
	return &Provable{policy: p, module: module}, nil
}

// TargetSize implements cuventransport.SizePolicy and feeds the meter.
func (p *Provable) TargetSize(direction cuventransport.Direction, kind cuventransport.Kind, minWire, maxWire int) int {
	d, w := p.policy.DrawAndChoose(direction, minWire, maxWire)
	if direction <= cuventransport.ServerToClient {
		p.meters[direction].Record(minWire, d, w)
	}
	return w
}

// SetLowDataMode makes the policy exactly default padding while on.
func (p *Provable) SetLowDataMode(on bool) { p.policy.SetLowDataMode(on) }

// SetExpensivePath halves the padding budget while on.
func (p *Provable) SetExpensivePath(on bool) { p.policy.SetExpensivePath(on) }

// ProvableStats are the U1 and U10 numbers 诊断 shows; only these scalars
// leave the tunnel's memory.
type ProvableStats struct {
	// Module is true when a shaper module's tables are in use.
	Module bool
	channel.Stats
	// Meter is the upstream length-privacy reading (the client shapes
	// upstream envelopes only).
	Meter meter.Estimate
}

// Stats returns the counters and the meter's reading.
func (p *Provable) Stats() ProvableStats {
	return ProvableStats{
		Module: p.module,
		Stats:  p.policy.Stats(),
		Meter:  p.meters[cuventransport.ClientToServer].Estimate(),
	}
}

// Reset clears the meters, as at tunnel close.
func (p *Provable) Reset() {
	for i := range p.meters {
		p.meters[i].Reset()
	}
}
