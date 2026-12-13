package http3

import (
	"bytes"
	"io"
	"math/rand/v2"
	"testing"
)

// arrivingStream is a QUIC stream whose bytes arrive in chunks: TryRead returns what has arrived, Read waits for
// (delivers) the next chunk when nothing has.
type arrivingStream struct {
	datagramStream // unused
	data           []byte
	arrived, off   int
	sizes          []int
	i              int
	blocking       int // Reads that had to wait
}

func (a *arrivingStream) arrive() bool {
	if a.arrived == len(a.data) {
		return false
	}
	a.arrived = min(len(a.data), a.arrived+a.sizes[a.i%len(a.sizes)])
	a.i++
	return true
}

func (a *arrivingStream) TryRead(b []byte) (int, error) {
	if a.off == len(a.data) {
		return 0, io.EOF
	}
	n := copy(b, a.data[a.off:a.arrived])
	a.off += n
	return n, nil
}

func (a *arrivingStream) Read(b []byte) (int, error) {
	if a.off == a.arrived && a.off < len(a.data) {
		a.blocking++
		a.arrive()
	}
	return a.TryRead(b)
}

func (a *arrivingStream) SetDataHook(func() bool) {}
func (a *arrivingStream) WaitReadable()           {}

// patch 51: TryRead, used as the relay's hook and uplink goroutine use it (TryRead as chunks arrive; a Read only
// when Buffered), reads a body of small DATA frames (empty ones and an unknown frame among them) back byte-exact
// whatever the chunks, and a Read is needed only for a frame header split across chunks or for what is not DATA.
func TestDataHookTryReadByteExact(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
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
			body = appendFrame(body, 0x0, nil)
		case 11:
			body = appendFrame(body, 0x21, []byte("grease"))
		}
	}
	for _, sizes := range [][]int{{1}, {2, 3}, {1300, 7, 1}, {1290}, {4096}, {65536}} {
		src := &arrivingStream{data: bytes.Clone(body), sizes: sizes}
		s := testStream(src)
		s.datagramStream = src
		s.SetReadAhead()
		var got []byte
		buf := make([]byte, 32<<10)
		tries, reads := 0, 0
	loop:
		for src.arrive() || src.off < len(src.data) || s.Buffered() {
			for {
				n, err := s.TryRead(buf)
				tries++
				got = append(got, buf[:n]...)
				if err != nil {
					t.Fatalf("sizes %v: TryRead: %v", sizes, err)
				}
				if n == 0 {
					break
				}
			}
			if s.Buffered() {
				n, err := s.Read(buf)
				reads++
				got = append(got, buf[:n]...)
				if err == io.EOF {
					break loop
				}
				if err != nil {
					t.Fatalf("sizes %v: Read: %v", sizes, err)
				}
			}
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("sizes %v: %d bytes differ from the %d sent", sizes, len(got), len(want))
		}
		t.Logf("sizes %v: %d TryReads, %d Reads, %d of them waited", sizes, tries, reads, src.blocking)
	}
}

// patch 51: without read-ahead the stream takes no hook, and TryRead returns nothing.
func TestDataHookNeedsReadAhead(t *testing.T) {
	src := &arrivingStream{data: appendFrame(nil, 0x0, []byte("abc")), sizes: []int{100}}
	s := testStream(src)
	s.datagramStream = src
	if s.SetDataHook(func() bool { return true }) {
		t.Fatal("SetDataHook took a hook without read-ahead")
	}
	src.arrive()
	if n, err := s.TryRead(make([]byte, 10)); n != 0 || err != nil {
		t.Fatalf("TryRead without read-ahead: %d, %v", n, err)
	}
	s.SetReadAhead()
	if !s.SetDataHook(func() bool { return true }) {
		t.Fatal("SetDataHook refused a read-ahead stream")
	}
	if n, err := s.TryRead(make([]byte, 10)); n != 3 || err != nil {
		t.Fatalf("TryRead: %d, %v", n, err)
	}
}
