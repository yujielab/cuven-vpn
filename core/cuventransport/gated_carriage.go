package cuventransport

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Gated reliable carriage (NEG rcg, for 智能): the session keeps loss repair, flow-start copies and split envelopes
// (fec, dup, spl) on QUIC DATAGRAMs, and moves every data envelope to DATAGRAM capsules on the request stream only
// while its sender measures the path as lossy AND itself as backlogged. Each end gates its own direction: the relay
// the download, the client the upload. Nothing new is on the wire: capsules are the fallback every peer reads.
//
// Why a gate, and why both conditions. On a clean path a stream only adds head-of-line delay. On a lossy path an
// app-limited flow (a call, a game) is better on datagrams with repair: in the in-process real-time measure the
// stream cost 93 ms of jitter at 3 % loss and 292 ms at 10 %, against 2.7 and 6.9 ms on datagrams. A backlogged
// sender is bulk, which gains from hiding the loss (docs/research/SOLOMON-CC.md: an in-tunnel HTTP/3 download at
// 10 % loss, median 12.0 Mbit/s with every data envelope on the stream, 0 of 30 collapses). The whole session
// switches at once, so no flow is ever split between the two lanes; a lane chosen by packet size was measured to
// collapse the same download to 1.1–1.8 Mbit/s and is not built.
//
// rcg changes no controller: the downlink stays the session's own (plain BBRv1 where the client asked bb1), so the
// loss response an observer sees is unchanged. It is never granted together with rc (relay_hub.go).

const (
	gatedInterval = 250 * time.Millisecond
	gatedMinSent  = 20 // packets per interval for a loss sample
	gatedAlpha    = 0.25
	// The loss gate: on above gatedLossOn, off below gatedLossOff.
	gatedLossOn  = 0.01
	gatedLossOff = 0.005
	// The backlog gate, on the smoothed share of intervals found backlogged: on above gatedBacklogOn, off below
	// gatedBacklogOff (about 1.5 s of app-limited sending from a full backlog, at gatedAlpha).
	gatedBacklogOn  = 0.6
	gatedBacklogOff = 0.2
	// An interval is backlogged when the sender offered at least gatedBacklogShare of what its window carries in a
	// round trip (cwnd per smoothed RTT; a BBR window is about twice the path's rate, so bulk at the path's rate
	// reads about one half), or left at least gatedBacklogQueue envelopes waiting in its send queue.
	gatedBacklogShare = 0.3
	gatedBacklogQueue = 8
)

// GatedStats is what a GatedMeter reads from its connection and send queue once per interval.
type GatedStats struct {
	Sent, Lost uint64        // cumulative packets
	Window     uint64        // the congestion window, bytes
	SRTT       time.Duration // 0: unknown
	Queued     int           // data envelopes waiting in the send queue
}

// GatedMeter is one direction's gate. Not safe for concurrent use: the writer goroutine owns it.
type GatedMeter struct {
	at                time.Time
	sent, lost        uint64
	offered           int // bytes noted since the last sample
	loss, backlog     float64
	primed            bool
	lossy, backlogged bool
}

// NewGatedMeter returns a gate in the reliable state: an inner sender's slow start that meets the path's raw loss
// before the first samples is cut to a window it regains slowly, while on a clean or app-limited session the first
// moments on the stream cost nothing measurable.
func NewGatedMeter() *GatedMeter {
	return &GatedMeter{lossy: true, backlogged: true, backlog: 1}
}

// Note records n bytes of data handed to the connection.
func (g *GatedMeter) Note(n int) {
	if g != nil {
		g.offered += n
	}
}

// Reliable reports whether data envelopes ride the stream now; stats is read at most once per interval. A nil
// meter never does.
func (g *GatedMeter) Reliable(now time.Time, stats func() GatedStats) bool {
	if g == nil {
		return false
	}
	if !g.at.IsZero() && now.Sub(g.at) < gatedInterval {
		return g.lossy && g.backlogged
	}
	s := stats()
	if g.at.IsZero() {
		g.at, g.sent, g.lost, g.offered = now, s.Sent, s.Lost, 0
		return g.lossy && g.backlogged
	}
	elapsed := now.Sub(g.at)
	// The backlog sample, every interval (an idle interval is not backlogged).
	sample := 0.0
	if s.Queued >= gatedBacklogQueue {
		sample = 1
	} else if s.SRTT > 0 && s.Window > 0 {
		capacity := float64(s.Window) / s.SRTT.Seconds() // bytes per second the window carries
		if float64(g.offered)/elapsed.Seconds() >= gatedBacklogShare*capacity {
			sample = 1
		}
	}
	g.backlog += gatedAlpha * (sample - g.backlog)
	switch {
	case g.backlog > gatedBacklogOn:
		g.backlogged = true
	case g.backlog < gatedBacklogOff:
		g.backlogged = false
	}
	// The loss sample, once the interval holds enough packets (the window stays open until then).
	if ds, dl := s.Sent-g.sent, s.Lost-g.lost; ds >= gatedMinSent {
		rate := min(float64(dl)/float64(ds), 1)
		if !g.primed {
			g.loss, g.primed = rate, true
		} else {
			g.loss += gatedAlpha * (rate - g.loss)
		}
		switch {
		case g.loss > gatedLossOn:
			g.lossy = true
		case g.loss < gatedLossOff:
			g.lossy = false
		}
		g.sent, g.lost = s.Sent, s.Lost
	}
	g.at, g.offered = now, 0
	return g.lossy && g.backlogged
}

// Loss is the smoothed loss of the connection's packets (0 before the first sample).
func (g *GatedMeter) Loss() float64 {
	if g == nil {
		return 0
	}
	return g.loss
}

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

// State reports the two conditions (tests and diagnostics).
func (g *GatedMeter) State() (lossy, backlogged bool) { return g.lossy, g.backlogged }

// ConnGatedStats reads conn's counters and queued (the send queue's waiting data envelopes) for a GatedMeter.
func ConnGatedStats(conn *quic.Conn, queued func() int) func() GatedStats {
	return func() GatedStats {
		s := conn.ConnectionStats()
		return GatedStats{Sent: s.PacketsSent, Lost: s.PacketsLost, Window: s.CongestionWindow, SRTT: s.SmoothedRTT, Queued: queued()}
	}
}
