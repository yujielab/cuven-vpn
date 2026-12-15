package quic

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
)

// Cuven: patch 51. A receive stream's data hook lets its reader take what arrives on the connection's goroutine,
// without a wakeup of the goroutine that reads: when a STREAM frame is queued, the hook runs (instead of the signal
// that wakes a blocked Read) once the stream's mutex is released, and when it returns false the reader is woken as
// before. The hook reads with TryRead, which never waits, and waits with WaitReadable, which consumes nothing. A
// stream without a hook is unchanged.

// SetDataHook sets the hook run on the connection's goroutine whenever a STREAM frame is queued on the stream (nil
// removes it). The hook must not block; it returns true when the reader need not be woken (it took what it could
// use and will be called again on the next frame), false to wake a blocked Read or WaitReadable as without a hook.
func (s *ReceiveStream) SetDataHook(hook func() bool) {
	s.mutex.Lock()
	s.dataHook = hook
	pending := s.hookDue
	s.hookDue = false
	s.mutex.Unlock()
	if pending || hook == nil {
		s.signalRead() // nothing queued for the hook is left unannounced
	}
}

// takeDataHook returns the hook when a frame arrived for it; the caller holds the mutex.
func (s *ReceiveStream) takeDataHook() func() bool {
	if !s.hookDue {
		return nil
	}
	s.hookDue = false
	return s.dataHook
}

// TryRead is Read without waiting: it returns what is already queued (0 and no error when nothing is), and the
// stream's end or error when that is next. It returns 0 at once while a Read is in progress.
func (s *ReceiveStream) TryRead(p []byte) (int, error) {
	select {
	case s.readOnce <- struct{}{}:
	default:
		return 0, nil
	}
	defer func() { <-s.readOnce }()

	s.mutex.Lock()
	queuedStreamWindowUpdate, queuedConnWindowUpdate, n, err := s.readImpl(p, true)
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if queuedStreamWindowUpdate {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if queuedConnWindowUpdate {
		s.sender.onHasConnectionData()
	}
	return n, err
}

// WaitReadable returns when a Read would not block (data is queued, or the stream ended, was canceled or closed)
// or after the stream's reader was signalled, which may be spurious: the caller checks again. It consumes nothing
// and ignores the read deadline.
func (s *ReceiveStream) WaitReadable() {
	s.mutex.Lock()
	if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
		s.dequeueNextFrame()
	}
	ready := s.currentFrame != nil || s.currentFrameIsLast || s.errorRead || s.closeForShutdownErr != nil ||
		s.cancelledLocally || s.isRemoteCancellationEffective()
	s.mutex.Unlock()
	if !ready {
		<-s.readChan
	}
}

// SetDataHook is [ReceiveStream.SetDataHook] (Cuven: patch 51), with one difference: the hook runs once after the
// connection has handled the packets it had received, not once per frame, so the frames of packets that arrived
// together are taken in one call.
func (s *Stream) SetDataHook(hook func() bool) {
	if d, ok := s.sender.(dataHookDeferrer); ok {
		s.receiveStr.mutex.Lock()
		s.receiveStr.hookDeferrer = d
		s.receiveStr.mutex.Unlock()
	}
	s.receiveStr.SetDataHook(hook)
}

// dataHookDeferrer runs a stream's data hook later on the connection's goroutine: the Conn, after a batch of packets.
type dataHookDeferrer interface {
	deferDataHook(*ReceiveStream)
}

// runOrDeferHook runs the hook that a frame was queued for, or has the connection run it after its batch.
func (s *ReceiveStream) runOrDeferHook(hook func() bool) {
	if s.hookDeferrer != nil {
		s.hookDeferrer.deferDataHook(s)
		return
	}
	if !hook() {
		s.signalRead()
	}
}

// runDeferredHook runs the stream's current hook; without one (removed meanwhile) the reader is woken.
func (s *ReceiveStream) runDeferredHook() {
	s.mutex.Lock()
	hook := s.dataHook
	s.mutex.Unlock()
	if hook == nil || !hook() {
		s.signalRead()
	}
}

func (c *Conn) deferDataHook(s *ReceiveStream) {
	if !s.hookQueued {
		s.hookQueued = true
		c.dueDataHooks = append(c.dueDataHooks, s)
	}
}

// runDataHooks runs the hooks deferred while packets were handled; on the connection's goroutine.
func (c *Conn) runDataHooks() {
	for i, s := range c.dueDataHooks {
		s.hookQueued = false
		c.dueDataHooks[i] = nil
		s.runDeferredHook()
	}
	c.dueDataHooks = c.dueDataHooks[:0]
}

// TryRead is [ReceiveStream.TryRead] (Cuven: patch 51).
func (s *Stream) TryRead(p []byte) (int, error) { return s.receiveStr.TryRead(p) }

// WaitReadable is [ReceiveStream.WaitReadable] (Cuven: patch 51).
func (s *Stream) WaitReadable() { s.receiveStr.WaitReadable() }

// setInlineSend turns Config.InlineSend on for a connection's send queue (Cuven: patch 51).
func setInlineSend(s sender, on bool) {
	if q, ok := s.(*sendQueue); ok {
		q.inline = on
	}
}

// inlineSendMax is the most packets a batch sent inline holds: an upload's acknowledgements and a paced flow's
// packets. A larger batch means the connection sends at a high rate, where a write may find the socket's buffer
// full and wait; the send queue's goroutine waits for it instead, so the connection goes on handling packets.
const inlineSendMax = 2

// inlineSize reports whether p is a batch small enough to send inline.
func inlineSize(p *udp.PacketBuffer, gsoSize uint16) bool {
	return gsoSize == 0 || len(p.Data) <= inlineSendMax*int(gsoSize)
}

// sendInline writes p on the caller's goroutine, the connection's, which is the queue's only producer: with
// nothing queued or being written (inflight is 0, and only Send raises it), no earlier packet can be overtaken. A
// write error that Run would return is queued for Run to return. False when Run has stopped: Send then drops p as
// it would have.
func (h *sendQueue) sendInline(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN) bool {
	select {
	case <-h.runStopped:
		return false
	default:
	}
	if err := h.conn.Write(p.Data, gsoSize, ecn); err != nil && !udp.IsSendMsgSizeErr(err) {
		h.inflight.Add(1)
		h.queue <- queueEntry{err: err} // the queue is empty: this does not block
	}
	p.Release()
	return true
}
