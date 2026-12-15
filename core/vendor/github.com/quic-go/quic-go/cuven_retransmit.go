package quic

import (
	"sort"
	"sync/atomic"

	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 48 (core/REGISTRY.md §5). Offset-ordered stream retransmission, DEFAULT OFF.
//
// Upstream queues a stream's lost frames for retransmission in the order their packets are declared lost. After a
// path migration every outstanding packet is declared lost at once, in packet-number order (MigratedPath), which
// is offset order, except for what a PTO moved: QueueProbePacket declares the FIRST outstanding packet lost and
// sends its frames again in a new packet, the highest-numbered one. A PTO that fires while the peer is unreachable
// on the old path (the usual case in a handover: the sender notices nothing until the client's first packet from
// its new address) therefore puts the stream's lowest offsets LAST in the retransmission order. The receiver then
// gets everything else first and can deliver nothing to the application until the whole old flight (a congestion
// window from the old path, about 190 kB at 50 Mbit/s and 30 ms) has been sent again under the new path's fresh
// window: about 300 ms later in the archived handover cell (lab, n=6 per arm before the pause: 340–510 ms to the
// first new byte without it, 170–200 ms with it; not re-measured since).
//
// With the switch on, a stream's retransmission queue is kept in offset order, so the lowest offset goes first
// whatever order the losses were declared in. Nothing changes on the wire but the order of retransmitted STREAM
// frames within a stream.

var orderedRetransmission atomic.Bool

// SetOrderedStreamRetransmission turns offset-ordered stream retransmission on or off for every connection of the
// process (default off). It is read each time a frame is queued for retransmission.
func SetOrderedStreamRetransmission(on bool) { orderedRetransmission.Store(on) }

// OrderedStreamRetransmission reports the switch.
func OrderedStreamRetransmission() bool { return orderedRetransmission.Load() }

// queueRetransmissionFrame adds sf to a stream's retransmission queue: at the end (upstream), or in offset order
// (frames with the same offset keep their arrival order) when the switch is on.
func queueRetransmissionFrame(q []*wire.StreamFrame, sf *wire.StreamFrame) []*wire.StreamFrame {
	if !orderedRetransmission.Load() || len(q) == 0 || q[len(q)-1].Offset <= sf.Offset {
		return append(q, sf)
	}
	i := sort.Search(len(q), func(i int) bool { return q[i].Offset > sf.Offset })
	q = append(q, nil)
	copy(q[i+1:], q[i:])
	q[i] = sf
	return q
}
