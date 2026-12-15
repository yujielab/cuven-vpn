package quic

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// WriteKept writes p as Write does, but the caller promises never to change p's bytes again, so the STREAM frames
// carrying them hold slices of p instead of copies (Cuven: patch 56). A frame keeps its slice until it is
// acknowledged or the stream is done with it, retransmissions included, so p stays reachable that long. A sender
// that keeps the bytes it wrote anyway (a resume buffer) then holds them once, not twice, and the copy into a
// pooled frame is gone. The few bytes Write buffers at its end (canBufferStreamFrame) are still copied.
func (s *SendStream) WriteKept(p []byte) (int, error) {
	s.writeOnce <- struct{}{}
	defer func() { <-s.writeOnce }()
	s.mutex.Lock()
	s.keptNext = true
	s.mutex.Unlock()
	isNewlyCompleted, n, err := s.write(p, nil)
	if isNewlyCompleted {
		s.sender.onStreamCompleted(s.streamID)
	}
	return n, err
}

// popKeptStreamFrame takes up to maxBytes of a WriteKept buffer into a frame that holds a slice of it. The frame is
// not pooled: putting it back leaves its data alone.
func (s *SendStream) popKeptStreamFrame(maxBytes protocol.ByteCount) *wire.StreamFrame {
	n := min(protocol.ByteCount(len(s.dataForWriting)), maxBytes)
	f := &wire.StreamFrame{
		StreamID:       s.streamID,
		Offset:         s.writeOffset,
		DataLenPresent: true,
		Data:           s.dataForWriting[:n:n],
	}
	if n == protocol.ByteCount(len(s.dataForWriting)) {
		s.dataForWriting = nil
		s.signalWrite()
		return f
	}
	s.dataForWriting = s.dataForWriting[n:]
	if s.canBufferStreamFrame() {
		s.signalWrite()
	}
	return f
}
