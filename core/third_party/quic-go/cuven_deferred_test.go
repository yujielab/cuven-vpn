package quic

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// deferSender counts the sender's wake-ups.
type deferSender struct{ woken atomic.Int32 }

func (s *deferSender) onHasConnectionData()                                                {}
func (s *deferSender) onHasStreamData(protocol.StreamID, *SendStream)                      { s.woken.Add(1) }
func (s *deferSender) onHasStreamRetransmission(protocol.StreamID, *SendStream)            {}
func (s *deferSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {}
func (s *deferSender) updateStreamPriority(protocol.StreamID)                              {}
func (s *deferSender) recordStreamPriorityUpdated(protocol.StreamID, int8, bool)           {}
func (s *deferSender) onStreamCompleted(protocol.StreamID)                                 {}
func (s *deferSender) onStreamCreditReleased(protocol.StreamID)                            {}

func newDeferStream(t *testing.T) (*SendStream, *deferSender) {
	t.Helper()
	cfc := newConnectionFlowController(1<<20, 1<<20, nil, utils.NewRTTStats(), utils.DefaultLogger)
	cfc.UpdateSendWindow(1 << 20)
	fc := newStreamFlowController(4, cfc, 1<<20, 1<<20, 1<<20, utils.NewRTTStats(), utils.DefaultLogger)
	sender := &deferSender{}
	return newSendStream(context.Background(), 4, sender, fc, false), sender
}

// drain pops every frame of s (a packet of maxBytes each) while write runs, and returns the frames' data.
func drain(t *testing.T, s *SendStream, maxBytes protocol.ByteCount, write func()) [][]byte {
	t.Helper()
	done := make(chan struct{})
	go func() { write(); close(done) }()
	var frames [][]byte
	var offset protocol.ByteCount
	// The sender runs once woken; a write that queues data wakes it, a deferred one does not.
	for sender := s.sender.(*deferSender); sender.woken.Load() == 0; {
		select {
		case <-done:
		default:
			continue
		}
		break
	}
	for {
		select {
		case <-done:
			if s.nextFrame == nil && len(s.dataForWriting) == 0 {
				return frames
			}
		default:
		}
		s.mutex.Lock()
		f, _, _ := s.popNewStreamFrameForPacket(maxBytes, protocol.Version1)
		s.mutex.Unlock()
		if f == nil {
			continue
		}
		if f.Offset != offset {
			t.Fatalf("frame at offset %d, want %d", f.Offset, offset)
		}
		offset += f.DataLen()
		frames = append(frames, bytes.Clone(f.Data))
	}
}

// Cuven: patch 43. A deferred header does not wake the sender and leaves in the first frame of the write after
// it; the stream's bytes and flow control are unchanged.
func TestCuvenWriteDeferred(t *testing.T) {
	hdr := []byte{0, 0x80, 0, 0x40, 0}
	payload := bytes.Repeat([]byte{7}, 4000)
	s, sender := newDeferStream(t)
	if n, err := s.WriteDeferred(hdr); n != len(hdr) || err != nil {
		t.Fatalf("WriteDeferred: %d, %v", n, err)
	}
	if sender.woken.Load() != 0 {
		t.Fatal("the deferred write woke the sender")
	}
	frames := drain(t, s, 1200, func() {
		if _, err := s.Write(payload); err != nil {
			t.Error(err)
		}
	})
	if len(frames[0]) <= len(hdr) || !bytes.Equal(frames[0][:len(hdr)], hdr) {
		t.Fatalf("first frame %d bytes: the header left alone", len(frames[0]))
	}
	if got := bytes.Join(frames, nil); !bytes.Equal(got, append(bytes.Clone(hdr), payload...)) {
		t.Fatalf("stream bytes differ: %d, want %d", len(got), len(hdr)+len(payload))
	}
	if sent := s.flowController.bytesSent; sent != protocol.ByteCount(len(hdr)+len(payload)) {
		t.Fatalf("flow control counted %d bytes, want %d", sent, len(hdr)+len(payload))
	}

	// Without it (upstream): the header written first is a frame of its own.
	s, _ = newDeferStream(t)
	frames = drain(t, s, 1200, func() {
		_, _ = s.Write(hdr)
	})
	if len(frames) != 1 || len(frames[0]) != len(hdr) {
		t.Fatalf("upstream path changed: %d frames", len(frames))
	}
}
