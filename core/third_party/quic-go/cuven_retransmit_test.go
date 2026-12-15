package quic

import (
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: R18 handover patch. With the switch off the retransmission queue is upstream's FIFO; with it on, frames
// queue in offset order whatever order they were declared lost in, and equal offsets keep their order.
func TestCuvenOrderedRetransmissionQueue(t *testing.T) {
	frame := func(off int, tag byte) *wire.StreamFrame {
		return &wire.StreamFrame{Offset: protocol.ByteCount(off), Data: []byte{tag}}
	}
	// A migration after one PTO: packets 2..5 are declared lost in order, then the PTO probe's packet, which
	// carries the stream's first bytes again.
	lost := []*wire.StreamFrame{frame(1000, 'b'), frame(2000, 'c'), frame(3000, 'd'), frame(4000, 'e'), frame(0, 'a'), frame(2000, 'C')}
	offsets := func(q []*wire.StreamFrame) (out []int) {
		for _, f := range q {
			out = append(out, int(f.Offset))
		}
		return out
	}
	equal := func(a, b []int) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}

	defer SetOrderedStreamRetransmission(false)
	SetOrderedStreamRetransmission(false)
	var q []*wire.StreamFrame
	for _, f := range lost {
		q = queueRetransmissionFrame(q, f)
	}
	if got, want := offsets(q), []int{1000, 2000, 3000, 4000, 0, 2000}; !equal(got, want) {
		t.Fatalf("switch off: queue %v, want upstream's FIFO %v", got, want)
	}

	SetOrderedStreamRetransmission(true)
	q = nil
	for _, f := range lost {
		q = queueRetransmissionFrame(q, f)
	}
	if got, want := offsets(q), []int{0, 1000, 2000, 2000, 3000, 4000}; !equal(got, want) {
		t.Fatalf("switch on: queue %v, want offset order %v", got, want)
	}
	if q[2].Data[0] != 'c' || q[3].Data[0] != 'C' {
		t.Fatalf("frames with the same offset changed order: %q then %q", q[2].Data, q[3].Data)
	}
}
