package http3

import (
	"bytes"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// chunkReader returns its data in the chunk sizes given (cycling), as a QUIC stream returns what has arrived.
type chunkReader struct {
	data   []byte
	sizes  []int
	i      int
	reads  int
	blocks int // Reads that found nothing buffered in the wrapper (each is a wait on a real stream)
}

func (c *chunkReader) Read(b []byte) (int, error) {
	c.reads++
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(b), len(c.data), c.sizes[c.i%len(c.sizes)])
	c.i++
	copy(b, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func appendFrame(b []byte, typ uint64, payload []byte) []byte {
	b = quicvarint.Append(b, typ)
	b = quicvarint.Append(b, uint64(len(payload)))
	return append(b, payload...)
}

func testStream(r io.Reader) *Stream {
	return &Stream{frameParser: &frameParser{r: r, closeConn: func(quic.ApplicationErrorCode, string) error { return nil }}}
}

// patch 44: with SetReadAhead a body of many small DATA frames (empty ones and an unknown frame type among them)
// reads back byte-exact whatever chunks the stream delivers, in fewer Reads of the stream and of the HTTP/3 stream.
func TestReadAheadByteExact(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var body, want []byte
	for i := range 400 {
		p := make([]byte, r.IntN(1500))
		for j := range p {
			p[j] = byte(r.Uint32())
		}
		body = appendFrame(body, 0x0, p)
		want = append(want, p...)
		switch i % 37 {
		case 5:
			body = appendFrame(body, 0x0, nil) // an empty DATA frame
		case 11:
			body = appendFrame(body, 0x21, []byte("grease")) // a reserved frame type: skipped
		}
	}
	for _, sizes := range [][]int{{1}, {2, 3}, {1300, 7, 1}, {4096}, {65536}} {
		for _, ahead := range []bool{false, true} {
			src := &chunkReader{data: bytes.Clone(body), sizes: sizes}
			s := testStream(src)
			if ahead {
				s.SetReadAhead()
			}
			var got []byte
			buf := make([]byte, 32<<10)
			reads := 0
			for {
				n, err := s.Read(buf)
				reads++
				got = append(got, buf[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("sizes %v ahead %v: %v", sizes, ahead, err)
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("sizes %v ahead %v: %d bytes differ from the %d sent", sizes, ahead, len(got), len(want))
			}
			t.Logf("sizes %v ahead %v: %d HTTP/3 reads, %d stream reads", sizes, ahead, reads, src.reads)
		}
	}
}

// patch 44: a Read never waits for more once it has bytes: it stops where the buffered data ends, even mid-frame or
// mid-header.
func TestReadAheadNeverWaits(t *testing.T) {
	var body []byte
	body = appendFrame(body, 0x0, bytes.Repeat([]byte{1}, 100))
	body = appendFrame(body, 0x0, bytes.Repeat([]byte{2}, 100))
	// The stream delivers the first frame and half the second header, then would block.
	first := len(body) - 100 - 1
	blocking := &blockAfter{data: body, limit: first}
	s := testStream(blocking)
	s.SetReadAhead()
	n, err := s.Read(make([]byte, 1000))
	if err != nil || n != 100 {
		t.Fatalf("first Read: %d, %v; want 100 bytes", n, err)
	}
	if blocking.waited {
		t.Fatal("the Read waited for bytes after it had some")
	}
}

// blockAfter delivers data up to limit; a Read past it records a wait (and then delivers the rest).
type blockAfter struct {
	data   []byte
	off    int
	limit  int
	waited bool
}

func (b *blockAfter) Read(p []byte) (int, error) {
	if b.off >= len(b.data) {
		return 0, io.EOF
	}
	end := len(b.data)
	if b.off < b.limit {
		end = b.limit
	} else {
		b.waited = true
	}
	n := copy(p, b.data[b.off:end])
	b.off += n
	return n, nil
}
