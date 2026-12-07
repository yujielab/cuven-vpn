package mobile

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// Page-load latency switches (DESIGN19 REL-4 part 1 and LOSSY-E), process-wide, in memory only, read at each Cuven
// Solomon start. Both default to on; the final measurement sets the shipped defaults.
var (
	flowFairQueue   atomic.Bool // wg.Config.FlowFairQueue: flow starts first, per-flow fair uplink queue
	flowDuplication atomic.Bool // wg.Config.FlowDuplication: LOSSY-E's spaced copy of flow-start messages
)

func init() {
	flowFairQueue.Store(true)
	flowDuplication.Store(true)
	wg.SetTCPTermOptimistic(true)
}

// SetTCPTermOptimistic turns TCP 加速's optimistic open on or off (wg/tcpterm.go): the app's first bytes follow the
// CONNECT request at once instead of after the relay's answer (one round trip less to the first byte); a refusal
// then resets the connection instead of falling back to WireGuard. On by default; only matters with TCP 加速 on.
func SetTCPTermOptimistic(on bool) { wg.SetTCPTermOptimistic(on) }

// SetFlowFairQueue turns flow-start priority and per-flow fair queueing on the uplink on or off for the next start.
func SetFlowFairQueue(on bool) { flowFairQueue.Store(on) }

// SetFlowDuplication turns LOSSY-E (one spaced copy of each flow's first messages on the HTTPS/3 carrier, within 3 %
// of the bytes sent) on or off for the next start. It is never on in 高安全模式 or 智能模式 (flowDupConfig).
func SetFlowDuplication(on bool) { flowDuplication.Store(on) }

// flowDupConfig is a start's Config.FlowDuplication: the switch, on the HTTPS/3 carrier, never in 高安全模式 or
// 智能模式 (the Config's rule).
func flowDupConfig(https3, highSecurity bool) bool {
	return https3 && !highSecurity && !experimentsSmart.Load() && flowDuplication.Load()
}
