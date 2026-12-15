package romeclient

import (
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/idletick"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// Quiet timers (R21 efficiency-5): an idle session's loops do not wake for ticks that have no work.
//
// A session with no flow woke 4 times a second in supervise (14,400 an hour) to find nothing to acknowledge and no
// ping due, 4 times a second in carrier T's watch, and once a second in the uplink sampler. None of that reaches the
// wire, and all of it wakes the CPU of a phone that is doing nothing else.
//
//   - supervise arms only the tick that has work (session.go): while idle, the keepalive's.
//   - The uplink sampler (startup.go) and carrier T's watch (carrier_t.go) have no event to wait for, so their
//     period doubles while they see nothing, up to quietSampleMax and quietWatchMax, and returns to the base on the
//     first tick that sees traffic or an open stream. The cost: a carrier T that announces its end (GOAWAY) while
//     idle is noticed up to quietWatchMax later than before; a connection that dies is still found by the session
//     stream's reader at once.
//
// On the wire nothing moves: the keepalive, ROME_FLOW_ACK and ROME_PING leave at the ticks of the same 250 ms grid
// as before, the jittered pings included (TestSuperviseScheduleGolden compares the schedule with the ticker loop's). No
// dormancy: the session, its connection and its keepalive stay as they are.
//
// An experiment, off by default: "quiet" in the experiment list turns it on (the relay's half is quiet-relay).
// The saving is not measured.
const (
	expQuiet       = "quiet"
	quietSampleMax = 8 * time.Second
	quietWatchMax  = 2 * time.Second
)

// superviseFires, sampleFires and watchFires count the three loops' timer fires in this process (tests, and a
// wake-up read-out).
var superviseFires, sampleFires, watchFires atomic.Uint64

// kickSupervise brings a parked supervise back to its ticks: a flow or a UDP payload. It costs
// one atomic load when supervise is not parked.
func (s *Session) kickSupervise() {
	if s.supParked.Load() {
		select {
		case s.supWake <- struct{}{}:
		default:
		}
	}
}

// quietBackoff is the idletick option for a loop without an event to wait for: max with quiet timers, none without.
func quietBackoff(max time.Duration, fires *atomic.Uint64) idletick.Options {
	o := idletick.Options{Fires: fires}
	if exp.On(expQuiet) {
		o.Backoff = max
	}
	return o
}
