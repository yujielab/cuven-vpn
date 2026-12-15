package http3

import (
	"errors"
	"os"
)

// WriteKept writes b in DATA frames as Write does, but the payload goes to the QUIC stream with WriteKept (Cuven:
// patch 56): the caller promises never to change b's bytes again, and the STREAM frames hold slices of b instead
// of copies. The DATA frame headers are copied as before.
func (s *Stream) WriteKept(b []byte) (int, error) {
	s.keptPayload = true
	defer func() { s.keptPayload = false }()
	return s.Write(b)
}

// writePayload writes a DATA frame's payload bytes: kept during WriteKept, when the stream takes them.
func (s *Stream) writePayload(b []byte) (int, error) {
	if s.keptPayload {
		if k, ok := s.datagramStream.(interface{ WriteKept([]byte) (int, error) }); ok {
			n, err := k.WriteKept(b)
			return n, maybeReplaceError(err)
		}
	}
	return s.writeUnframed(b)
}

// WriteKept is the quic stream's WriteKept, closing the send side on an error as Write does (Cuven: patch 56).
func (s *stateTrackingStream) WriteKept(b []byte) (int, error) {
	n, err := s.Stream.WriteKept(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeSend()
	}
	return n, err
}
