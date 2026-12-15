package quic

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: patch 60. Queueing without waking the sender, so that what an application prepares in several steps (a
// window raise, a request's HEADERS written with WriteDeferred) leaves in the one packet that the step which does
// wake the sender (a Write, Conn.PadPing) causes, instead of each in a packet of its own.

// queuedSender is the connection's side: the framer takes the stream, and nothing is scheduled.
type queuedSender interface {
	addActiveStreamQueued(protocol.StreamID, *SendStream)
	addStreamControlQueued(protocol.StreamID, streamControlFrameGetter)
}

func (c *Conn) addActiveStreamQueued(id protocol.StreamID, str *SendStream) {
	c.framer.AddActiveStream(id, str)
}

func (c *Conn) addStreamControlQueued(id protocol.StreamID, str streamControlFrameGetter) {
	c.framer.AddStreamWithControlFrames(id, str)
}

// hasDeferred reports whether the stream holds bytes WriteDeferred queued that no Write has sent yet.
func (s *SendStream) hasDeferred() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.nextFrame != nil && s.nextFrameDeferred && s.resetErr == nil && s.shutdownErr == nil
}

// QueueDeferred makes the bytes WriteDeferred queued on the stream part of the next packet the connection sends,
// without causing one: the caller follows with whatever should carry them (Conn.PadPing, a write on another
// stream). It reports whether there was anything to queue. Without it such bytes wait for the stream's next Write
// or Close (Cuven: patch 60).
func (s *Stream) QueueDeferred() bool {
	if !s.sendStr.hasDeferred() {
		return false
	}
	if q, ok := s.sender.(queuedSender); ok {
		q.addActiveStreamQueued(s.StreamID(), s.sendStr)
	} else {
		s.sender.onHasStreamData(s.StreamID(), s.sendStr)
	}
	return true
}

// RaiseReceiveWindowQueued is RaiseReceiveWindow whose MAX_STREAM_DATA and MAX_DATA frames wait for the next packet
// the connection sends instead of causing one (Cuven: patch 60).
func (s *Stream) RaiseReceiveWindowQueued(stream, conn uint64) {
	if !s.receiveStr.raiseQueued(stream, conn) {
		return
	}
	if q, ok := s.sender.(queuedSender); ok {
		q.addStreamControlQueued(s.StreamID(), s)
	} else {
		s.sender.onHasStreamControlFrame(s.StreamID(), s)
	}
}

// raiseQueued raises the windows as RaiseReceiveWindow does and reports whether the stream's own was raised; the
// connection's window update is taken by the next packet packed (Conn.sendPackets asks the flow controller).
func (s *ReceiveStream) raiseQueued(stream, conn uint64) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.cancelledLocally || s.cancelledRemotely || s.closeForShutdownErr != nil {
		return false
	}
	streamRaised, _ := s.flowController.Raise(protocol.ByteCount(stream), protocol.ByteCount(conn), monotime.Now())
	if streamRaised {
		s.queuedMaxStreamData = true
	}
	return streamRaised
}
