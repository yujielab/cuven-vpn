package quic

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/protocol"
)

// repeatSender counts retransmission wake-ups and stands in for the connection's bytes sent.
type repeatSender struct {
	deferSender
	retransmit atomic.Int32
	sent       atomic.Uint64
}

func (s *repeatSender) bytesSentSoFar() uint64 { return s.sent.Load() }

func (s *repeatSender) onHasStreamRetransmission(protocol.StreamID, *SendStream) { s.retransmit.Add(1) }

// Cuven: patch 38. A frame below the repeat offset is queued once more after the spacing, with its bytes and no
// more; the copy is popped with the repeat handler (no stream accounting), the stream's own frame keeps its handler,
// and nothing beyond the offset or after the acknowledgement repeats.
func TestCuvenRepeat(t *testing.T) {
	s, _ := newDeferStream(t)
	sender := &repeatSender{}
	s.sender = sender
	s.SetRepeat(10, func() time.Duration { return time.Millisecond }, 0)
	go func() { _, _ = s.Write(bytes.Repeat([]byte{7}, 30)) }()
	var first ackhandler.StreamFrame
	for first.Frame == nil {
		f, _, _ := s.popStreamFrame(20, protocol.Version1)
		first = f
	}
	second, _, _ := s.popStreamFrame(100, protocol.Version1)
	if first.Frame.Offset != 0 || first.Frame.DataLen() <= 10 || second.Frame == nil || second.Frame.Offset != first.Frame.DataLen() {
		t.Fatalf("frames at %d (+%d) and %v", first.Frame.Offset, first.Frame.DataLen(), second.Frame)
	}
	deadline := time.Now().Add(2 * time.Second)
	for sender.retransmit.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no repeat was queued")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // a frame beyond the offset would have been queued by now too
	rep, more := s.popRetransmissionFrame(100, protocol.Version1)
	if rep.Frame == nil || more || rep.Frame.Offset != 0 || !bytes.Equal(rep.Frame.Data, bytes.Repeat([]byte{7}, 10)) || rep.Frame.Fin {
		t.Fatalf("repeat %+v (more %v), want the first 10 bytes once", rep.Frame, more)
	}
	if _, ok := rep.Handler.(sendStreamRepeatHandler); !ok {
		t.Fatalf("repeat handler %T", rep.Handler)
	}
	if n := s.numOutstandingFrames; n != 2 {
		t.Fatalf("%d outstanding frames, want the 2 first copies", n)
	}
	rep.Handler.OnLost(rep.Frame) // a lost repeat is not retransmitted
	if len(s.retransmissionQueue) != 0 || s.numOutstandingFrames != 2 {
		t.Fatal("a lost repeat changed the stream's state")
	}

	// Acknowledged before the spacing: no repeat.
	s, _ = newDeferStream(t)
	sender = &repeatSender{}
	s.sender = sender
	s.SetRepeat(1000, func() time.Duration { return 20 * time.Millisecond }, 0)
	go func() { _, _ = s.Write([]byte("hello")) }()
	var f ackhandler.StreamFrame
	for f.Frame == nil {
		g, _, _ := s.popStreamFrame(100, protocol.Version1)
		f = g
	}
	f.Handler.OnAcked(f.Frame)
	time.Sleep(60 * time.Millisecond)
	if sender.retransmit.Load() != 0 || len(s.repeatQueue) != 0 {
		t.Fatal("a repeat was queued for acknowledged data")
	}

	// A busy connection: more than busy bytes sent after the first copy, no repeat; at most busy, a repeat.
	for _, tc := range []struct {
		sent   uint64
		repeat bool
	}{{9000, false}, {8000, true}} {
		s, _ = newDeferStream(t)
		sender = &repeatSender{}
		s.sender = sender
		s.SetRepeat(1000, func() time.Duration { return 5 * time.Millisecond }, 8000)
		go func() { _, _ = s.Write([]byte("hello")) }()
		var g ackhandler.StreamFrame
		for g.Frame == nil {
			g, _, _ = s.popStreamFrame(100, protocol.Version1)
		}
		sender.sent.Add(tc.sent)
		time.Sleep(60 * time.Millisecond)
		if got := sender.retransmit.Load() == 1; got != tc.repeat {
			t.Fatalf("%d bytes sent after the first copy: repeat %v, want %v", tc.sent, got, tc.repeat)
		}
	}
}

// Cuven: patch 38, SetRepeatWhole. However many frames carry the stream's start, the stream queues SetRepeatCopies
// copies in all: each is one frame from offset 0 with the bytes below the offset sent by then, so a frame popped
// after the first copy is in the second, and nothing is queued after the last.
func TestCuvenRepeatWhole(t *testing.T) {
	s, _ := newDeferStream(t)
	sender := &repeatSender{}
	s.sender = sender
	s.SetRepeat(25, func() time.Duration { return 30 * time.Millisecond }, 0)
	s.SetRepeatCopies(2)
	s.SetRepeatWhole(true)
	go func() { _, _ = s.Write(bytes.Repeat([]byte{7}, 40)) }()
	pop := func(size protocol.ByteCount) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			if f, _, _ := s.popStreamFrame(size, protocol.Version1); f.Frame != nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("no frame")
			}
		}
	}
	copyFrame := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			s.mutex.Lock()
			n := len(s.repeatQueue)
			s.mutex.Unlock()
			if n > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no copy was queued")
			}
			time.Sleep(time.Millisecond)
		}
		rep, more := s.popRetransmissionFrame(100, protocol.Version1)
		if rep.Frame == nil || more || rep.Frame.Offset != 0 || !bytes.Equal(rep.Frame.Data, bytes.Repeat([]byte{7}, want)) || rep.Frame.Fin {
			t.Fatalf("copy %+v (more %v), want the first %d bytes in one frame", rep.Frame, more, want)
		}
		if _, ok := rep.Handler.(sendStreamRepeatHandler); !ok {
			t.Fatalf("copy handler %T", rep.Handler)
		}
	}
	pop(12) // two frames before the first copy
	pop(12)
	s.mutex.Lock()
	sent := len(s.repeatStart)
	s.mutex.Unlock()
	if sent == 0 || sent >= 25 {
		t.Fatalf("%d bytes of the start in two small frames", sent)
	}
	copyFrame(sent)
	pop(100) // the rest, after the first copy: the second copy holds everything below the offset
	copyFrame(25)
	time.Sleep(100 * time.Millisecond)
	if n := len(s.repeatQueue); n != 0 || sender.retransmit.Load() != 2 {
		t.Fatalf("%d more copies queued, %d wake-ups: want 2 copies in all", n, sender.retransmit.Load())
	}

	// A copy is one frame in one packet: with room for part of it, that part is sent and the rest is not.
	s, _ = newDeferStream(t)
	s.sender = &repeatSender{}
	s.SetRepeat(25, func() time.Duration { return time.Millisecond }, 0)
	s.SetRepeatWhole(true)
	go func() { _, _ = s.Write(bytes.Repeat([]byte{7}, 40)) }()
	pop(100)
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mutex.Lock()
		n := len(s.repeatQueue)
		s.mutex.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no copy was queued")
		}
		time.Sleep(time.Millisecond)
	}
	before := RepeatCopiesSent.Load()
	rep, more := s.popRetransmissionFrame(15, protocol.Version1)
	if rep.Frame == nil || more || rep.Frame.Offset != 0 || rep.Frame.DataLen() == 0 || rep.Frame.DataLen() >= 25 ||
		rep.Frame.Length(protocol.Version1) > 15 || len(s.repeatQueue) != 0 || RepeatCopiesSent.Load() != before+1 {
		t.Fatalf("copy %+v (more %v, %d queued): want one frame within 15 bytes and nothing left", rep.Frame, more, len(s.repeatQueue))
	}
}
