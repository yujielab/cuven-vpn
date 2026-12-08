package http3

import (
	"io"

	"github.com/quic-go/quic-go/quicvarint"
)

// Cuven: patch 44. readAhead reads a request stream ahead for its frame parser: one Read of the QUIC stream fills
// its buffer with everything that has arrived (up to its size), and the frame headers and payloads after it are taken
// from memory. Without it a frame header is read one byte at a time from the stream (a Read, with its lock, per byte)
// and each Read of the HTTP/3 stream returns one DATA frame's payload at most.
type readAhead struct {
	r        io.Reader
	buf      []byte
	off, end int
	err      error // the underlying Read's error, returned once buf is drained
}

const readAheadSize = 32 << 10

func newReadAhead(r io.Reader) *readAhead { return &readAhead{r: r, buf: make([]byte, readAheadSize)} }

// fill reads once from the underlying stream into an empty buffer (blocking).
func (a *readAhead) fill() {
	n, err := a.r.Read(a.buf)
	a.off, a.end, a.err = 0, n, err
}

func (a *readAhead) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if a.off == a.end {
		if a.err != nil {
			err := a.err
			a.err = nil
			return 0, err
		}
		if len(b) >= len(a.buf) {
			return a.r.Read(b) // nothing buffered: a large read goes straight through
		}
		a.fill()
		if a.off == a.end {
			err := a.err
			a.err = nil
			return 0, err
		}
	}
	n := copy(b, a.buf[a.off:a.end])
	a.off += n
	return n, nil
}

// ReadByte implements io.ByteReader, so quicvarint reads a frame header from memory.
func (a *readAhead) ReadByte() (byte, error) {
	var b [1]byte
	if _, err := a.Read(b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// buffered is what a Read returns without blocking.
func (a *readAhead) buffered() int { return a.end - a.off }

// dataHeader parses a DATA frame header buffered next: its payload length and the header's size, ok false when the
// next frame is another type or its header is not wholly buffered.
func (a *readAhead) dataHeader() (length uint64, size int, ok bool) {
	b := a.buf[a.off:a.end]
	t, n, err := quicvarint.Parse(b)
	if err != nil || t != 0x0 {
		return 0, 0, false
	}
	l, m, err := quicvarint.Parse(b[n:])
	if err != nil {
		return 0, 0, false
	}
	return l, n + m, true
}

// takeDataHeader consumes a buffered DATA frame header into the frame parser, without ParseNext's allocations.
// With a qlogger it declines, so ParseNext records the frame.
func (s *Stream) takeDataHeader(a *readAhead) bool {
	if s.qlogger != nil || s.parsedTrailer {
		return false
	}
	l, size, ok := a.dataHeader()
	if !ok {
		return false
	}
	a.off += size
	s.frameParser.isData, s.frameParser.remaining = true, l
	return true
}

// readAheadNext prepares the next DATA frame from the buffer before Read's parse loop: true when one with a payload
// is now current.
func (s *Stream) readAheadNext() bool {
	a, ok := s.frameParser.r.(*readAhead)
	if !ok {
		return false
	}
	for s.takeDataHeader(a) {
		if s.frameParser.remaining > 0 {
			return true
		}
	}
	return false
}

// SetReadAhead (Cuven: patch 44) makes the stream read ahead from QUIC: frame headers are parsed from memory and
// one Read returns the payloads of several DATA frames when they have already arrived, never waiting for more once
// it has some. Call it at a frame boundary, before reading the body, from the goroutine that reads.
func (s *Stream) SetReadAhead() {
	if _, ok := s.frameParser.r.(*readAhead); !ok {
		s.frameParser.r = newReadAhead(s.frameParser.r)
	}
}

// readMore continues a Read that got n bytes into b: the payloads of further DATA frames that are already buffered.
func (s *Stream) readMore(b []byte, n int) (int, error) {
	a, ok := s.frameParser.r.(*readAhead)
	if !ok {
		return n, nil
	}
	for n < len(b) && a.buffered() > 0 {
		if !s.frameParser.HasMoreData() {
			if s.parsedTrailer {
				return n, nil
			}
			if s.takeDataHeader(a) {
				continue // an empty DATA frame leaves HasMoreData false: parse the next
			}
			if _, _, ok := a.dataHeader(); !ok {
				return n, nil // another frame type, or a header not yet complete: the next Read takes it
			}
			if _, err := s.frameParser.ParseNext(s.qlogger); err != nil { // with a qlogger
				return n, maybeReplaceError(err) // cannot happen for a buffered DATA header
			}
			continue
		}
		m, err := s.frameParser.Read(b[n:min(len(b), n+a.buffered())])
		n += m
		if err != nil {
			return n, maybeReplaceError(err)
		}
	}
	return n, nil
}
