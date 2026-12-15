package cuventransport

import (
	"sync/atomic"
	"time"
)

// Quiet timers, the relay's half (R21 efficiency-5; romeclient/quiet.go has the client's): a session without a TCP
// flow does not wake its acknowledger 4 times a second. Per idle session that is 14,400 timer fires an hour for
// nothing; a relay holds many idle sessions. On the wire nothing moves: ROME_FLOW_ACK leaves at the ticks of the
// same 250 ms grid (TestRomeAckScheduleGolden). An experiment, off by default: "quiet-relay" in -rome-exp turns it on.
const (
	expQuietRelay = "quiet-relay"
	romeAckTick   = 250 * time.Millisecond
)

// romeAckFires counts the acknowledgers' timer fires in this process.
var romeAckFires atomic.Uint64

// flowOpened tells the acknowledger that the session has a TCP flow.
func (s *romeSession) flowOpened() {
	select {
	case s.ackFlows <- struct{}{}:
	default:
	}
}
