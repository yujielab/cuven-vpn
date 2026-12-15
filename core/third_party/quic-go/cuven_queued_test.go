package quic

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// queuedTestSender counts what wakes the connection's sender and what is only queued (Cuven: patch 60).
type queuedTestSender struct {
	woken, queuedData, queuedControl atomic.Int32
}

func (s *queuedTestSender) onHasConnectionData()                                     { s.woken.Add(1) }
func (s *queuedTestSender) onHasStreamData(protocol.StreamID, *SendStream)           { s.woken.Add(1) }
func (s *queuedTestSender) onHasStreamRetransmission(protocol.StreamID, *SendStream) {}
func (s *queuedTestSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {
	s.woken.Add(1)
}
func (s *queuedTestSender) updateStreamPriority(protocol.StreamID)                    {}
func (s *queuedTestSender) recordStreamPriorityUpdated(protocol.StreamID, int8, bool) {}
func (s *queuedTestSender) onStreamCompleted(protocol.StreamID)                       {}
func (s *queuedTestSender) onStreamCreditReleased(protocol.StreamID)                  {}
func (s *queuedTestSender) addActiveStreamQueued(protocol.StreamID, *SendStream)      { s.queuedData.Add(1) }
func (s *queuedTestSender) addStreamControlQueued(protocol.StreamID, streamControlFrameGetter) {
	s.queuedControl.Add(1)
}

func newQueuedStream(t *testing.T) (*Stream, *queuedTestSender) {
	t.Helper()
	cfc := newConnectionFlowController(128<<10, 5<<20, nil, utils.NewRTTStats(), utils.DefaultLogger)
	cfc.UpdateSendWindow(1 << 20)
	fc := newStreamFlowController(4, cfc, 64<<10, 4<<20, 1<<20, utils.NewRTTStats(), utils.DefaultLogger)
	sender := &queuedTestSender{}
	return newStream(context.Background(), 4, sender, fc, false), sender
}

// Cuven: patch 60. Bytes WriteDeferred queued join the next packet through QueueDeferred without a wake-up of the
// sender, and are then popped as an ordinary STREAM frame; with nothing deferred it does nothing.
func TestCuvenQueueDeferred(t *testing.T) {
	s, sender := newQueuedStream(t)
	if s.QueueDeferred() {
		t.Fatal("QueueDeferred reported bytes on a new stream")
	}
	if n, err := s.WriteDeferred([]byte("headers")); n != 7 || err != nil {
		t.Fatalf("WriteDeferred: %d, %v", n, err)
	}
	if sender.woken.Load() != 0 {
		t.Fatal("WriteDeferred woke the sender")
	}
	if !s.QueueDeferred() {
		t.Fatal("QueueDeferred found nothing after WriteDeferred")
	}
	if sender.woken.Load() != 0 || sender.queuedData.Load() != 1 {
		t.Fatalf("QueueDeferred: %d wake-ups, %d queued, want 0 and 1", sender.woken.Load(), sender.queuedData.Load())
	}
	f, _, _ := s.popStreamFrame(1200, protocol.Version1)
	if f.Frame == nil || string(f.Frame.Data) != "headers" || f.Frame.Offset != 0 {
		t.Fatalf("the queued bytes were not popped as the stream's first frame: %+v", f.Frame)
	}
	if s.QueueDeferred() {
		t.Fatal("QueueDeferred reported bytes that were already sent")
	}
	// A deferred frame followed by a Write leaves with it, as before the patch: nothing is left to queue.
	s2, sender2 := newQueuedStream(t)
	_, _ = s2.WriteDeferred([]byte("h"))
	done := make(chan struct{})
	go func() { _, _ = s2.Write([]byte("data")); close(done) }()
	for sender2.woken.Load() == 0 {
	}
	f, _, _ = s2.popStreamFrame(1200, protocol.Version1)
	<-done
	if f.Frame == nil || string(f.Frame.Data) != "hdata" {
		t.Fatalf("a Write after WriteDeferred sent %q, want both in one frame", f.Frame.Data)
	}
}

// Cuven: patch 60. RaiseReceiveWindowQueued raises both windows and queues MAX_STREAM_DATA without waking the
// sender; the frame is there for the next packet.
func TestCuvenRaiseReceiveWindowQueued(t *testing.T) {
	s, sender := newQueuedStream(t)
	s.RaiseReceiveWindowQueued(2<<20, 3<<20)
	if sender.woken.Load() != 0 || sender.queuedControl.Load() != 1 {
		t.Fatalf("%d wake-ups, %d queued control, want 0 and 1", sender.woken.Load(), sender.queuedControl.Load())
	}
	f, ok, _ := s.getControlFrame(monotime.Now())
	msd, isMSD := f.Frame.(*wire.MaxStreamDataFrame)
	if !ok || !isMSD || msd.MaximumStreamData != 2<<20 {
		t.Fatalf("control frame %+v, want MAX_STREAM_DATA of the raised window", f.Frame)
	}
	// A raise that changes nothing queues nothing.
	s.RaiseReceiveWindowQueued(1<<20, 1<<20)
	if sender.queuedControl.Load() != 1 || sender.woken.Load() != 0 {
		t.Fatal("a raise below the sizes queued or woke")
	}
}
