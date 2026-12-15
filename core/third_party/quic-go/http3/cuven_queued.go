package http3

// Cuven: patch 60. A request whose HEADERS frame does not leave in a packet of its own.

// deferredWriter writes through quic-go patch 43's WriteDeferred: the bytes are queued without waking the sender
// (a frame too large for one packet's buffer is written as usual).
type deferredWriter struct {
	d interface{ WriteDeferred([]byte) (int, error) }
}

func (w deferredWriter) Write(p []byte) (int, error) { return w.d.WriteDeferred(p) }

// SetDeferRequestHeader makes SendRequestHeader queue the request's HEADERS frame without waking the QUIC sender:
// it leaves with the request's first data (the next Write or Close), or in the next packet the connection sends
// once QueueDeferred was called. Call it before SendRequestHeader. Off by default.
func (s *RequestStream) SetDeferRequestHeader(on bool) { s.deferRequestHeader = on }

// QueueDeferred is [quic.Stream.QueueDeferred] on the request stream: the deferred HEADERS frame joins the next
// packet the connection sends, without causing one. It reports whether there was anything to queue.
func (s *RequestStream) QueueDeferred() bool {
	if q := s.str.QUICStream(); q != nil {
		return q.QueueDeferred()
	}
	return false
}

// RaiseReceiveWindowQueued is [quic.Stream.RaiseReceiveWindowQueued] on the request stream.
func (s *RequestStream) RaiseReceiveWindowQueued(stream, conn uint64) {
	if q := s.str.QUICStream(); q != nil {
		q.RaiseReceiveWindowQueued(stream, conn)
		return
	}
	s.str.RaiseReceiveWindow(stream, conn)
}
