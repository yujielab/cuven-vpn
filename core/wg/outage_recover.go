package wg

import (
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// 断网快速恢复 (Solomon reconnect track; quic-go patch 37, Config.ProbeCeiling): the HTTPS/3 carrier's interval
// between application-data PTO probes stops growing at the ceiling for quicProbeWindow from the first PTO of a run,
// and the first 1-RTT packet heard from the relay while PTOs run sends one probe at once. Without it quic-go doubles
// the interval up to 60 s: after a 10 s outage the client's next probe is seconds away, and a window full of packets
// lost in the outage sends nothing until then. The relay's side is cuven-wg-relay -quic-probe-ceiling. Off (zero)
// by default; the lab row sets CUVEN_QUIC_PROBE_CEILING=ms, the app 实验性功能's outage-recover.
//
// The cost and the tell: during an outage with a probe outstanding, one probe packet per ceiling for at most
// quicProbeWindow (at 200 ms about 75 packets) instead of quic-go's doubling series (about 6 in 15 s).
var quicProbeCeiling atomic.Int64

// quicProbeWindow is how long a run of PTOs probes at the ceiling: longer than the matrix's 10 s outage.
const quicProbeWindow = 15 * time.Second

// QUICProbeCeilingDefault is the ceiling the app's switch sets (Rome's recover-probe uses the same value).
const QUICProbeCeilingDefault = 200 * time.Millisecond

// SetQUICProbeCeiling sets the probe ceiling of HTTPS/3 carriers dialled from now on; zero or less is quic-go's
// backoff.
func SetQUICProbeCeiling(d time.Duration) { quicProbeCeiling.Store(int64(max(d, 0))) }

// applyProbeCeiling sets the switch's ceiling on a carrier's QUIC configuration.
func applyProbeCeiling(c *quic.Config) {
	if d := time.Duration(quicProbeCeiling.Load()); d > 0 {
		c.ProbeCeiling, c.ProbeCeilingWindow = d, quicProbeWindow
	}
}

// 封锁快速切换 (Solomon reconnect track, "survives a QUIC block" with a time; off by default, lab env
// CUVEN_STALL_TCP_LEG=1, app 实验性功能's stall-tcp-leg): the pre-dial a QUIC stall starts beside its confirming probe
// dials the relay's TCP carrier too, even on a network where QUIC worked. Without it that pre-dial is QUIC alone, so
// when the network starts dropping UDP the swap waits for the failed QUIC legs and then the usual race's head start
// before TCP is even dialled (in process, 80 ms path: about 2.8 s from the block to the next answer). The pre-dial's
// existing bound holds: at most one speculative TCP connection per network per 60 s, closed when unused.
var stallTCPLeg atomic.Bool

// EnableStallTCPLeg turns 封锁快速切换 on or off for stalls from now on.
func EnableStallTCPLeg(on bool) { stallTCPLeg.Store(on) }
