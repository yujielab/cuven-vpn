package cuventransport

import (
	"math"
	"sync/atomic"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/internal/gatemeter"
)

// Gated reliable carriage (NEG rcg, for 智能): the session keeps loss repair, flow-start copies and split envelopes
// (fec, dup, spl) on QUIC DATAGRAMs, and moves every data envelope to DATAGRAM capsules on the request stream only
// while its sender measures the path as lossy AND itself as backlogged (internal/gatemeter). Each end gates its own
// direction: the relay the download, the client the upload. Nothing new is on the wire: capsules are the fallback
// every peer reads.
//
// Why a gate, and why both conditions. On a clean path a stream only adds head-of-line delay. On a lossy path an
// app-limited flow (a call, a game) is better on datagrams with repair: in the in-process real-time measure the
// stream cost 93 ms of jitter at 3 % loss and 292 ms at 10 %, against 2.7 and 6.9 ms on datagrams. A sender the
// connection holds back is bulk, which gains from hiding the loss (docs/research/SOLOMON-CC.md: an in-tunnel HTTP/3
// download at 10 % loss, median 12.0 Mbit/s with every data envelope on the stream, 0 of 30 collapses). The whole
// session switches at once, so no flow is ever split between the two lanes; a lane chosen by packet size was
// measured to collapse the same download to 1.1–1.8 Mbit/s and is not built.
//
// What the gate does NOT catch (argued, not measured): an inner TCP that the raw loss has already cut far below the
// path's rate is not held back by the connection, so it reads as application-limited and stays on DATAGRAMs with
// loss repair, as without rcg. A blind sender cannot tell it from a call. The gate therefore turns on for transfers
// that fill the connection despite the loss, and its gain over loss repair there is unmeasured.
//
// Backlogged is the writer's own state: on the DATAGRAM lane, its send queue is not empty after it took an envelope
// (quic-go's 32-datagram queue is full, so the window or the pacer is the limit); on the stream lane, the stream
// holds at least GatedStreamBusy unsent bytes. The gate starts open (gatemeter.New says why).
//
// rcg changes no controller: the downlink stays the session's own (plain BBRv1 where the client asked bb1), so the
// loss response an observer sees is unchanged. It is never granted together with rc (relay_hub.go). The send
// queue's CoDel is not rescaled: on the stream lane the queue never stands (a capsule the stream has no room for is
// dropped at the stream's backlog bound, ReliableBacklog).

// GatedStreamBusy is the unsent stream bytes from which the stream lane counts as busy: half the smallest backlog
// bound (reliableMinBacklog), about seven full envelopes standing.
const GatedStreamBusy = reliableMinBacklog / 2

// GatedMeter and GatedStats are the gate and its counters (internal/gatemeter).
type (
	GatedMeter = gatemeter.Meter
	GatedStats = gatemeter.Stats
)

// NewGatedMeter returns a gate in the open state (DATAGRAMs).
func NewGatedMeter() *GatedMeter { return gatemeter.New() }

// GatedState is a writer's gate as the session's other senders read it: loss repair and flow-start copies stop
// while the session's data rides the stream (QUIC recovers its loss, so a repair or a copy there is spent bytes
// and a second lane's shape for nothing). The zero value is an open gate.
type GatedState struct {
	on   atomic.Bool
	loss atomic.Uint64 // math.Float64bits
}

// Set records the writer's lane and its meter's loss.
func (s *GatedState) Set(on bool, loss float64) {
	if s.on.Load() != on {
		s.on.Store(on)
	}
	s.loss.Store(math.Float64bits(loss))
}

// On reports whether data rides the stream now.
func (s *GatedState) On() bool { return s.on.Load() }

// Paused is FECSession.SetRepairGate's function: On, and the loss the gate measured.
func (s *GatedState) Paused() (bool, float64) {
	return s.on.Load(), math.Float64frombits(s.loss.Load())
}

// ConnGatedStats reads conn's packet counters for a GatedMeter.
func ConnGatedStats(conn *quic.Conn) func() GatedStats {
	return func() GatedStats {
		s := conn.ConnectionStats()
		return GatedStats{Sent: s.PacketsSent, Lost: s.PacketsLost}
	}
}
