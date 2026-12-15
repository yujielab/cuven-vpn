package cuventransport

import (
	"math"
	"sync/atomic"
	"time"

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
//
// The writer decides the lane only when it takes an envelope, so a reading from a writer that has been idle is
// stale: after GatedIdleOpen without an envelope it reads open, as the meter would decide at the next one.
type GatedState struct {
	on   atomic.Bool
	loss atomic.Uint64 // math.Float64bits
	idle atomic.Int64  // Unix nanoseconds since the writer waits with an empty queue; 0: it is sending
}

// GatedIdleOpen is the idle time after which a closed gate reads open: the meter's own off time (seven intervals
// without backlog).
const GatedIdleOpen = 7 * gatemeter.Interval

// Set records the writer's lane and its meter's loss, at an envelope.
func (s *GatedState) Set(on bool, loss float64) {
	if s.on.Load() != on {
		s.on.Store(on)
	}
	if s.idle.Load() != 0 {
		s.idle.Store(0)
	}
	s.loss.Store(math.Float64bits(loss))
}

// Idle records that the writer waits with an empty queue from now on.
func (s *GatedState) Idle(now time.Time) {
	if s.idle.Load() == 0 {
		s.idle.Store(now.UnixNano())
	}
}

// On reports whether data rides the stream now.
func (s *GatedState) On() bool { return s.onAt(time.Now()) }

func (s *GatedState) onAt(now time.Time) bool {
	if !s.on.Load() {
		return false
	}
	idle := s.idle.Load()
	return idle == 0 || now.UnixNano()-idle < int64(GatedIdleOpen)
}

// Paused is FECSession.SetRepairGate's function: On, and the loss the gate measured.
func (s *GatedState) Paused() (bool, float64) {
	return s.On(), math.Float64frombits(s.loss.Load())
}

// GatedLane is a writer's gate: its meter, the lane it last chose and the state it publishes. Both writers (the
// relay's download, the client's upload) drive it the same way, and the tests drive it as they do. Not safe for
// concurrent use; State is.
type GatedLane struct {
	meter  *GatedMeter
	stats  func() GatedStats
	stream func() int // the request stream's unsent bytes
	state  *GatedState
	on     bool
}

// NewGatedLane returns a writer's gate, open. stats reads the connection's packet counters, unsent the request
// stream's unsent bytes; state is where the lane is published.
func NewGatedLane(stats func() GatedStats, unsent func() int, state *GatedState) *GatedLane {
	return &GatedLane{meter: NewGatedMeter(), stats: stats, stream: unsent, state: state}
}

// Took is called for each envelope the writer took, with the data envelopes still waiting in its send queue, and
// reports the envelope's lane: true for the stream. A nil lane is never the stream.
//
// The sender's own state (internal/gatemeter): on the stream lane its unsent bytes, on the DATAGRAM lane a send
// queue that is not empty although the writer just took from it.
func (l *GatedLane) Took(now time.Time, queued int) bool {
	if l == nil {
		return false
	}
	busy := queued > 0
	if l.on {
		busy = l.stream() >= GatedStreamBusy
	}
	l.meter.Busy(now, busy)
	l.on = l.meter.Reliable(now, l.stats)
	l.state.Set(l.on, l.meter.Loss())
	return l.on
}

// Waiting is called when the writer is about to wait with an empty send queue: it is not busy from now on, whatever
// the last envelope saw (on the stream lane the last envelopes of a transfer leave unsent bytes behind, and without
// this the gate stayed closed through the idle time after it).
func (l *GatedLane) Waiting(now time.Time) {
	if l == nil {
		return
	}
	l.meter.Busy(now, false)
	l.state.Idle(now)
}

// ConnGatedStats reads conn's packet counters for a GatedMeter.
func ConnGatedStats(conn *quic.Conn) func() GatedStats {
	return func() GatedStats {
		s := conn.ConnectionStats()
		return GatedStats{Sent: s.PacketsSent, Lost: s.PacketsLost}
	}
}
