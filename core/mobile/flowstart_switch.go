package mobile

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// Page-load latency switches (DESIGN19 REL-4 part 1), process-wide, in memory only, read at each Cuven Solomon start.
// Both default to on; the final measurement sets the shipped defaults. LOSSY-E's default is shield's
// (push_defaults.go), not set here.
var flowFairQueue atomic.Bool // wg.Config.FlowFairQueue: flow starts first, per-flow fair uplink queue

func init() {
	flowFairQueue.Store(true)
	wg.SetTCPTermOptimistic(true)
}

// SetFlowFairQueue turns flow-start priority and per-flow fair queueing on the uplink on or off for the next start.
func SetFlowFairQueue(on bool) {
	quiet()
	flowFairQueue.Store(on)
}

// SetTCPTermOptimistic turns TCP 加速's optimistic open on or off (wg/tcpterm.go): the app's first bytes follow the
// CONNECT request at once instead of after the relay's answer (one round trip less to the first byte); a refusal
// then resets the connection instead of falling back to WireGuard. On by default; only matters with TCP 加速 on.
func SetTCPTermOptimistic(on bool) {
	quiet()
	wg.SetTCPTermOptimistic(on)
}

// priorityWriter is a tunnel that takes packets whose whole flow rides the flow-start lane (wg.Tunnel).
type priorityWriter interface {
	WritePriorityPacket([]byte) error
}
