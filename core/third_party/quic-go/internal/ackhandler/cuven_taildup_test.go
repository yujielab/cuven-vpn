package ackhandler

import (
	"fmt"
	"slices"
	"testing"
	"time"

	qcc "github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// tailStream is a stream's frame handler for the tail tests: it copies a frame once and logs what it is told.
type tailStream struct {
	log    []string
	copied bool
}

func (s *tailStream) OnAcked(f wire.Frame) { s.log = append(s.log, fmt.Sprintf("acked %p", f)) }
func (s *tailStream) OnLost(f wire.Frame)  { s.log = append(s.log, fmt.Sprintf("lost %p", f)) }
func (s *tailStream) DuplicateStreamFrame(f *wire.StreamFrame) protocol.ByteCount {
	if s.copied {
		return 0
	}
	s.copied = true
	return f.DataLen()
}

// tailRecorder records what an installed controller hears.
type tailRecorder struct {
	qcc.Controller
	lost       []qcc.LostPacket
	congestion []int64
	spurious   []int64
}

func (r *tailRecorder) OnAckEvent(e qcc.AckEvent) {
	r.lost = append(r.lost, e.Lost...)
	r.Controller.OnAckEvent(e)
}
func (r *tailRecorder) OnCongestionEvent(pn int64, ecn bool) {
	r.congestion = append(r.congestion, pn)
	r.Controller.OnCongestionEvent(pn, ecn)
}
func (r *tailRecorder) OnSpuriousLoss(pn int64) {
	r.spurious = append(r.spurious, pn)
	r.Controller.OnSpuriousLoss(pn)
}

// tailRun is a handler with packets 1..3 (pings), packet 4 (the flight's last packet, stream bytes 0..1000) and,
// after DuplicateTail, packet 5: the copy.
type tailRun struct {
	t          *testing.T
	h          *sentPacketHandler
	rec        *tailRecorder
	st         *tailStream
	orig, copy *wire.StreamFrame
	t0         monotime.Time
	next       protocol.PacketNumber
}

func newTailRun(t *testing.T) *tailRun {
	r := &tailRun{t: t, h: newCCRun(false).h, rec: &tailRecorder{Controller: qcc.NewReno()}, st: &tailStream{}, t0: monotime.Now()}
	r.h.DropPackets(protocol.EncryptionInitial, r.t0)
	r.h.DropPackets(protocol.EncryptionHandshake, r.t0)
	if err := r.h.SetCongestionControl(r.rec, r.t0); err != nil {
		t.Fatal(err)
	}
	r.next = 1
	r.pings(3)
	r.orig = &wire.StreamFrame{StreamID: 4, Offset: 0, Data: make([]byte, 1000)}
	r.data(r.orig)
	if n := r.h.DuplicateTail(r.t0, 0.2, 1500); n != 1000 {
		t.Fatalf("DuplicateTail queued %d bytes, want the last packet's 1000", n)
	}
	if n := r.h.DuplicateTail(r.t0, 0.2, 1500); n != 0 {
		t.Fatalf("a second call queued %d bytes", n)
	}
	r.copy = &wire.StreamFrame{StreamID: 4, Offset: 0, Data: make([]byte, 1000)}
	r.data(r.copy)
	return r
}

func (r *tailRun) pings(n int) {
	for range n {
		r.h.SentPacket(r.t0, r.next, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		r.next++
	}
}

func (r *tailRun) data(f *wire.StreamFrame) protocol.PacketNumber {
	pn := r.next
	r.h.SentPacket(r.t0, pn, protocol.InvalidPacketNumber, []StreamFrame{{Frame: f, Handler: r.st}}, nil, protocol.Encryption1RTT, protocol.ECNNon, 1100, false, false)
	r.next++
	return pn
}

func (r *tailRun) ack(ranges ...wire.AckRange) {
	r.t.Helper()
	if _, err := r.h.ReceivedAck(&wire.AckFrame{AckRanges: ranges}, protocol.Encryption1RTT, r.t0.Add(50*time.Millisecond)); err != nil {
		r.t.Fatal(err)
	}
}

func (r *tailRun) want(what string, streamLog []string, lost []qcc.LostPacket, congestion, spurious []int64) {
	r.t.Helper()
	if !slices.Equal(r.st.log, streamLog) {
		r.t.Fatalf("%s: the stream heard %q, want %q (orig %p, copy %p)", what, r.st.log, streamLog, r.orig, r.copy)
	}
	if !slices.Equal(r.rec.lost, lost) {
		r.t.Fatalf("%s: the controller's losses %+v, want %+v", what, r.rec.lost, lost)
	}
	if !slices.Equal(r.rec.congestion, congestion) {
		r.t.Fatalf("%s: congestion events %v, want %v", what, r.rec.congestion, congestion)
	}
	if !slices.Equal(r.rec.spurious, spurious) {
		r.t.Fatalf("%s: spurious losses %v, want %v", what, r.rec.spurious, spurious)
	}
}

func ptr(f *wire.StreamFrame, what string) string { return fmt.Sprintf("%s %p", what, f) }

// Cuven: patch 40. A copied pair and the controller: a loss the other packet made harmless is no loss event and
// queues nothing again; a loss the copy repaired afterwards is taken back; a loss the retransmission repaired, and
// the loss of both, stand.
func TestCuvenTailPair(t *testing.T) {
	t.Run("the original is acknowledged, then the copy is lost", func(t *testing.T) {
		r := newTailRun(t)
		r.ack(wire.AckRange{Smallest: 1, Largest: 4})
		r.pings(3) // 6..8
		r.ack(wire.AckRange{Smallest: 6, Largest: 8}, wire.AckRange{Smallest: 1, Largest: 4})
		// No third copy: the stream hears the copy's frame was delivered, not lost.
		r.want("copy lost", []string{ptr(r.orig, "acked"), ptr(r.copy, "acked")},
			[]qcc.LostPacket{{PacketNumber: 5, Bytes: 1100, NoCongestion: true}}, nil, nil)
		if len(r.h.tailDup.ranges) != 0 {
			t.Fatalf("the range stayed open: %+v", r.h.tailDup.ranges)
		}
	})
	t.Run("the copy is acknowledged, then the original is lost", func(t *testing.T) {
		r := newTailRun(t)
		r.pings(2) // 6, 7
		r.ack(wire.AckRange{Smallest: 5, Largest: 7}, wire.AckRange{Smallest: 1, Largest: 3})
		r.want("original lost", []string{ptr(r.copy, "acked"), ptr(r.orig, "acked")},
			[]qcc.LostPacket{{PacketNumber: 4, Bytes: 1100, NoCongestion: true}}, nil, nil)
	})
	t.Run("the original is lost, then the copy is acknowledged", func(t *testing.T) {
		r := newTailRun(t)
		r.pings(2) // 6, 7
		r.ack(wire.AckRange{Smallest: 6, Largest: 7}, wire.AckRange{Smallest: 1, Largest: 3})
		r.want("original lost", []string{ptr(r.orig, "lost")}, []qcc.LostPacket{{PacketNumber: 4, Bytes: 1100}}, []int64{4}, nil)
		r.ack(wire.AckRange{Smallest: 5, Largest: 7}, wire.AckRange{Smallest: 1, Largest: 3})
		r.want("copy acked", []string{ptr(r.orig, "lost"), ptr(r.copy, "acked")},
			[]qcc.LostPacket{{PacketNumber: 4, Bytes: 1100}}, []int64{4}, []int64{4})
		// The retransmission the loss queued is the range's last packet: lost, it needs no repair either.
		again := &wire.StreamFrame{StreamID: 4, Offset: 0, Data: make([]byte, 1000)}
		pn := r.data(again) // 8
		r.pings(3)          // 9..11
		r.ack(wire.AckRange{Smallest: 9, Largest: 11}, wire.AckRange{Smallest: 5, Largest: 7}, wire.AckRange{Smallest: 1, Largest: 3})
		r.want("retransmission lost", []string{ptr(r.orig, "lost"), ptr(r.copy, "acked"), ptr(again, "acked")},
			[]qcc.LostPacket{{PacketNumber: 4, Bytes: 1100}, {PacketNumber: int64(pn), Bytes: 1100, NoCongestion: true}}, []int64{4}, []int64{4})
	})
	t.Run("the original is lost and the retransmission repairs it", func(t *testing.T) {
		r := newTailRun(t)
		r.pings(2) // 6, 7
		r.ack(wire.AckRange{Smallest: 6, Largest: 7}, wire.AckRange{Smallest: 1, Largest: 3})
		again := &wire.StreamFrame{StreamID: 4, Offset: 0, Data: make([]byte, 1000)}
		r.data(again) // 8
		r.ack(wire.AckRange{Smallest: 6, Largest: 8}, wire.AckRange{Smallest: 1, Largest: 3})
		// The original's loss stands (no spurious report). The copy, three packets behind now, is declared lost
		// in the same ACK: its bytes are delivered, so it is no loss event and nothing is queued again.
		r.want("retransmission acked", []string{ptr(r.orig, "lost"), ptr(again, "acked"), ptr(r.copy, "acked")},
			[]qcc.LostPacket{{PacketNumber: 4, Bytes: 1100}, {PacketNumber: 5, Bytes: 1100, NoCongestion: true}}, []int64{4}, nil)
	})
	t.Run("both are lost", func(t *testing.T) {
		r := newTailRun(t)
		r.pings(3) // 6..8
		r.ack(wire.AckRange{Smallest: 6, Largest: 8}, wire.AckRange{Smallest: 1, Largest: 3})
		r.want("both lost", []string{ptr(r.orig, "lost"), ptr(r.copy, "lost")},
			[]qcc.LostPacket{{PacketNumber: 4, Bytes: 1100}, {PacketNumber: 5, Bytes: 1100}}, []int64{4, 5}, nil)
		if len(r.h.tailDup.ranges) != 0 {
			t.Fatalf("the range stayed open: %+v", r.h.tailDup.ranges)
		}
	})
}

// Cuven: patch 40. The open ranges are bounded.
func TestCuvenTailRangesBound(t *testing.T) {
	var s tailDupState
	for i := range 3 * tailRanges {
		s.note(4, protocol.ByteCount(i)*10, protocol.ByteCount(i)*10+10)
	}
	if len(s.ranges) != tailRanges || s.ranges[0].start != protocol.ByteCount(2*tailRanges)*10 {
		t.Fatalf("%d ranges, the oldest at %d", len(s.ranges), s.ranges[0].start)
	}
}
