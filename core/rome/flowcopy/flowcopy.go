// Package flowcopy decides when a Cuven Rome TCP flow on carrier Q sends its start twice (loss-3 and latency-4,
// phase 1): the flow's stream, each way, sends at most Copies more packets, each a spacing after the one before
// and each one frame holding the stream's first bytes sent by then, Below at most (quic-go patch 38, SetRepeat
// with SetRepeatWhole), so a lost first packet costs the spacing instead of a loss-detection round trip or a probe
// timeout. Cuven Solomon's TCP 加速 does the same under its dup grant
// (cuventransport.TCPTermRepeat; in process, 80 ms and 10 % loss, n=200: 135 → 94 ms to the first byte).
//
// A flow is armed only when both hold:
//   - the connection's handshake is complete, so a copy never rides a 0-RTT packet (a replayable flight is not
//     made larger, and the 0-RTT flight keeps the shape early-gate bounds);
//   - the connection declared a packet lost within Window (Watch), so a clean path carries no copies at all.
//
// The lab's Always switch arms every flow after the handshake, for the paired arm on a clean path.
//
// Patch 38's own rules still apply to each copy: none once every frame sent so far was acknowledged, none on a
// reset or closed stream, none when the connection sent more than Busy bytes since the first copy.
//
// The tell: on a path that is losing packets, at most Copies more packets per flow in each direction, 8 to 15 ms
// apart after the flow's first packet and no larger than its first Below bytes. Nothing on a clean path.
package flowcopy

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Below is how much of a flow's start is copied: one packet's worth.
	Below = 1200
	// Copies is how many copy packets a flow sends each way, at most.
	Copies = 2
	// Busy skips a copy when the connection sent more than this since the first copy (about 6 full packets).
	Busy = 8 << 10
	// Window is how long after a declared loss new flows are armed.
	Window = 30 * time.Second
)

// The switches (core/rome/exp): Client and Relay are built in; Always is the lab's.
const (
	Client = "flowcopy"
	Relay  = "flowcopy-relay"
	Always = "flowcopy-always"
)

// ClientArmed and RelayArmed count the flows each end of this process armed, for tests and the lab's read-out.
var ClientArmed, RelayArmed atomic.Uint64

// Watch remembers when a connection last declared a packet lost, from its loss count as read at each flow start.
// The count is only read when a flow starts, so a loss is dated by the first flow start after it: on a connection
// whose flows are far apart the window opens late and may cover a loss older than Window. It never opens without
// a loss. The zero value is ready; it is safe for concurrent use.
type Watch struct {
	mu   sync.Mutex
	seen bool
	lost uint64
	at   time.Time
	any  bool
}

// Recent takes the connection's count of packets declared lost (quic.ConnectionStats.PacketsLost, which can also
// fall when a loss proves spurious) and reports whether a loss was noticed within Window of now.
func (w *Watch) Recent(lost uint64, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case !w.seen:
		w.seen, w.lost = true, lost
		if lost > 0 {
			w.at, w.any = now, true
		}
	case lost > w.lost:
		w.lost, w.at, w.any = lost, now, true
	default:
		w.lost = lost // a spurious loss taken back: no new loss
	}
	return w.any && now.Sub(w.at) <= Window
}

// Arm reports whether a flow starting now sends its start twice: on is the end's switch, complete whether the
// handshake is complete, always the lab's switch, lost the connection's loss count.
func Arm(on, complete, always bool, w *Watch, lost uint64, now time.Time) bool {
	recent := w.Recent(lost, now) // read at every flow start, armed or not, so losses are dated
	return on && complete && (always || recent)
}
