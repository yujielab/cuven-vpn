package http3

import (
	"errors"
	"os"
)

// Cuven: patch 51. The HTTP/3 side of the QUIC stream's data hook (quic-go's cuven_datahook.go), for a stream read
// through patch 44's read-ahead: TryRead returns the payloads of the DATA frames already arrived without waiting,
// and WaitReadable waits for a Read that would not block, so a reader can take a stream's bytes on the connection's
// goroutine (the hook) and fall back to its own goroutine when that cannot.

type hookStream interface {
	SetDataHook(func() bool)
	TryRead([]byte) (int, error)
	WaitReadable()
}

// TryRead is Read without waiting; the error closes the receive side as Read's does.
func (s *stateTrackingStream) TryRead(b []byte) (int, error) {
	n, err := s.Stream.TryRead(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeReceive(err)
	}
	return n, err
}

// SetDataHook sets hook as the QUIC stream's data hook (nil removes it); false when the stream is not read ahead
// (SetReadAhead) or cannot take a hook. The hook runs on the connection's goroutine and must not block: it may call
// TryRead, and returns false to wake the stream's reader (see quic-go's ReceiveStream.SetDataHook).
func (s *Stream) SetDataHook(hook func() bool) bool {
	h, ok := s.datagramStream.(hookStream)
	if _, ra := s.frameParser.r.(*readAhead); !ok || !ra || s.qlogger != nil {
		return false
	}
	h.SetDataHook(hook)
	return true
}

// TryRead returns the payloads of the DATA frames already buffered or arrived, without waiting: 0 and no error when
// a Read would have to wait, or when what is next is not a DATA payload (a frame header not wholly arrived, another
// frame, the stream's end or an error), which the next Read returns. Only on a stream with a data hook.
func (s *Stream) TryRead(b []byte) (int, error) {
	a, ok := s.frameParser.r.(*readAhead)
	h, hok := s.datagramStream.(hookStream)
	if !ok || !hok || len(b) == 0 {
		return 0, nil
	}
	n := 0
	for n < len(b) {
		if a.buffered() == 0 && a.err == nil {
			a.tryFill(h)
		}
		if a.buffered() == 0 {
			return n, nil
		}
		if !s.frameParser.HasMoreData() {
			if s.parsedTrailer || !s.readAheadNext() {
				return n, nil
			}
			continue // the buffer may be empty after the header
		}
		m, err := s.frameParser.Read(b[n:min(len(b), n+a.buffered())])
		n += m
		if err != nil {
			return n, maybeReplaceError(err)
		}
		if n, err = s.readMore(b, n); err != nil {
			return n, err
		}
	}
	return n, nil
}

// WaitReadable returns when Read would not block (bytes are buffered, or the QUIC stream has data, its end or an
// error) or after the reader was signalled, which may be spurious. It consumes nothing.
func (s *Stream) WaitReadable() {
	h, ok := s.datagramStream.(hookStream)
	if !ok || s.Buffered() {
		return
	}
	h.WaitReadable()
}

// WaitReadableQUIC is WaitReadable without the look at the read-ahead: it waits on the QUIC stream alone and reads
// nothing a hook's TryRead writes, so a caller whose hook runs on another goroutine can call it outside the lock
// that serializes its reads. The caller has found the read-ahead empty under that lock (Buffered); a hook that
// leaves something in it afterwards returns false, which signals the stream's reader and ends this wait.
func (s *Stream) WaitReadableQUIC() {
	if h, ok := s.datagramStream.(hookStream); ok {
		h.WaitReadable()
	}
}

// Buffered reports whether the read-ahead holds bytes or an error that TryRead did not return: a frame header not
// wholly arrived, another frame, or the stream's end. A Read takes them.
func (s *Stream) Buffered() bool {
	a, ok := s.frameParser.r.(*readAhead)
	return ok && (a.buffered() > 0 || a.err != nil)
}

// tryFill fills an empty buffer with what the QUIC stream has, without waiting.
func (a *readAhead) tryFill(h hookStream) {
	n, err := h.TryRead(a.buf)
	a.off, a.end, a.err = 0, n, err
}
