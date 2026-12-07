package quic

import (
	"testing"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 22. UnsentBytes counts data never sent (the next frame, a blocked Write) and not lost data queued for
// retransmission.
func TestCuvenUnsentBytesNewOnly(t *testing.T) {
	s := &SendStream{}
	if n := s.UnsentBytes(); n != 0 {
		t.Fatalf("%d on a new stream", n)
	}
	s.nextFrame = &wire.StreamFrame{Data: make([]byte, 100)}
	s.dataForWriting = make([]byte, 50)
	s.retransmissionQueue = []*wire.StreamFrame{{Data: make([]byte, 1000)}, {Data: make([]byte, 7)}}
	if n := s.UnsentBytes(); n != 150 {
		t.Fatalf("UnsentBytes %d, want 150 (new data only)", n)
	}
}

// Cuven: patch 22, the flow controller's raise without the network (and without auto-tuning, which hides a shrink
// end to end).
func TestCuvenRaiseFlowController(t *testing.T) {
	newFC := func() *streamFlowController {
		cfc := newConnectionFlowController(128<<10, 5<<20, nil, utils.NewRTTStats(), utils.DefaultLogger)
		return newStreamFlowController(4, cfc, 64<<10, 4<<20, 0, utils.NewRTTStats(), utils.DefaultLogger)
	}
	now := monotime.Now()

	fc := newFC()
	if s, c := fc.Raise(16<<10, 16<<10, now); s || c {
		t.Fatalf("a raise below the sizes grew: stream %v, connection %v", s, c)
	}
	if fc.receiveWindowSize != 64<<10 || fc.connection.receiveWindowSize != 128<<10 || fc.raised || fc.connection.raised {
		t.Fatal("a raise below the sizes changed them")
	}
	if fc.GetWindowUpdate(now) != 0 {
		t.Fatal("a window update without a raise or consumption")
	}

	fc = newFC()
	fc.AddBytesRead(100)
	if s, c := fc.Raise(70<<10, 160<<10, now); !s || !c {
		t.Fatalf("raise: stream %v, connection %v", s, c)
	}
	if got := fc.GetWindowUpdate(now); got != 100+70<<10 {
		t.Fatalf("MAX_STREAM_DATA %d, want bytes read plus the new size %d", got, 100+70<<10)
	}
	if got := fc.connection.GetWindowUpdate(now); got != 100+160<<10 {
		t.Fatalf("MAX_DATA %d, want %d", got, 100+160<<10)
	}
	if fc.GetWindowUpdate(now) != 0 {
		t.Fatal("the forced update repeated")
	}

	fc = newFC()
	if s, c := fc.Raise(64<<20, 64<<20, now); !s || !c || fc.receiveWindowSize != 4<<20 || fc.connection.receiveWindowSize != 5<<20 {
		t.Fatalf("not bounded by the maximums: %d, %d", fc.receiveWindowSize, fc.connection.receiveWindowSize)
	}

	fc = newFC()
	fc.UpdateHighestReceived(10, true, now) // the final size is known
	if s, c := fc.Raise(2<<20, 2<<20, now); s || c {
		t.Fatalf("raised after the final size: stream %v, connection %v", s, c)
	}
}
