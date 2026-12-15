package cuventransport

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// Rome's tail repair (R21 loss-4 revised; built in, "-rome-exp tail-repair=off" turns it off; quic-go patch 40).
//
// A loss in a flight's last packet has nothing behind it to show the gap: the sender finds it a loss-detection
// delay or a probe timeout later, and on a lossy path that is where a short transfer's time goes. With tail repair
// the sender, when it runs out of data, sends the last packet's stream bytes once more. The copy is an ordinary
// packet (paced, windowed, counted in flight).
//
// The rate is the sender's own evidence of random loss: min(2 × floor, 20 %) of the bytes sent may be copies, where
// floor is the loss-tolerant sender's learned loss (losstol.FloorSample, the raw floor that udpfec's gate reads).
// It is 0, and no copy is sent, on a clean path (floor under 0.1 %, or nothing learned), under a policer hold and
// for romeFECHoldClear after one (the floor is then what a token bucket drops of the sender's excess, and a copy
// into a policer only costs tokens), and for a sender that is not loss-tolerant. The budget holds one packet
// (romeTailBurst), so a flight gets one copy of its last packet and the next copy waits for 1/rate packets' worth
// of bytes sent.
//
// The floor is not taught by the copies: a lost packet whose bytes the other packet of the pair delivered is no
// loss event for the sender (patch 40's pair rule), so the rate cannot feed on itself.
//
// The tell: on lossy paths only, the last packet of a flight is followed by one more packet of about its size,
// at most 20 % of the bytes. Not measured against a classifier; a clean path sends nothing extra.
const (
	// RomeTailRepair is the switch's name in core/rome/exp.
	RomeTailRepair = "tail-repair"

	romeTailFactor = 2.0
	romeTailMax    = 0.2
	romeTailClean  = romeFECFloorOff // 0.1 %
	romeTailBurst  = 1500            // bytes: one packet
)

// RomeTailRepairs counts the connections whose tail repair went from off to a rate, process-wide.
var RomeTailRepairs atomic.Uint64

// romeTailRate is the copy budget for a sender's floor sample at now.
func romeTailRate(s losstol.FloorSample, now time.Time) float64 {
	if s.Learned == 0 || s.Floor < romeTailClean || math.IsNaN(s.Floor) {
		return 0
	}
	if !s.HoldEnd.IsZero() && now.Sub(s.HoldEnd) < romeFECHoldClear {
		return 0
	}
	return min(romeTailFactor*s.Floor, romeTailMax)
}

// romeTailSetter is the part of *quic.Conn tail repair uses.
type romeTailSetter interface {
	SetTailDuplication(rate float64, burst int)
}

// romeTailArm ties conn's tail duplication to ctrl, its newly installed sender: a loss-tolerant sender sets the
// rate at each of its rounds; any other sender, and the switch off, leaves it off.
func romeTailArm(conn *quic.Conn, ctrl any) {
	if conn == nil {
		return
	}
	romeTailBind(conn, ctrl, exp.On(RomeTailRepair), time.Now)
}

func romeTailBind(conn romeTailSetter, ctrl any, on bool, now func() time.Time) {
	conn.SetTailDuplication(0, 0) // a new sender starts from no evidence
	if !on {
		return
	}
	var last float64 // touched on the connection's run loop only
	fn := func(s losstol.FloorSample) {
		rate := romeTailRate(s, now())
		if rate == last {
			return
		}
		if last == 0 {
			RomeTailRepairs.Add(1)
		}
		last = rate
		conn.SetTailDuplication(rate, romeTailBurst)
	}
	switch f := ctrl.(type) {
	case losstol.FloorNotifier:
		f.NotifyFloor(fn)
	case interface {
		NotifyFloor(func(losstol.FloorSample)) bool
	}:
		f.NotifyFloor(fn)
	}
}
