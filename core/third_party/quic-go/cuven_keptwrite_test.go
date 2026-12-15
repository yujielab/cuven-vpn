package quic

import (
	"bytes"
	"errors"
	"testing"
	"unsafe"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 56. A WriteKept stream's frames hold slices of the written buffer, except the few bytes Write
// buffers at its end; the bytes and offsets are those of a Write, a kept frame splits for retransmission like a
// pooled one, and putting kept frames back leaves the buffer alone.
func TestCuvenWriteKept(t *testing.T) {
	p := make([]byte, 20000)
	for i := range p {
		p[i] = byte(i * 7)
	}
	want := bytes.Clone(p)
	s, _ := newDeferStream(t)
	done := make(chan error, 1)
	go func() {
		n, err := s.WriteKept(p)
		if err == nil && n != len(p) {
			err = errShortKept
		}
		done <- err
	}()
	inside := func(b []byte) bool {
		lo, hi := uintptr(unsafe.Pointer(&p[0])), uintptr(unsafe.Pointer(&p[len(p)-1]))
		a := uintptr(unsafe.Pointer(&b[0]))
		return a >= lo && a <= hi
	}
	var frames []*wire.StreamFrame
	var got []byte
	var kept int
	finished := false
	for !finished || s.nextFrame != nil || len(s.dataForWriting) > 0 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			finished = true
		default:
		}
		s.mutex.Lock()
		f, _, _ := s.popNewStreamFrameForPacket(1200, protocol.Version1)
		s.mutex.Unlock()
		if f == nil {
			continue
		}
		if f.Offset != protocol.ByteCount(len(got)) {
			t.Fatalf("frame at offset %d, want %d", f.Offset, len(got))
		}
		if inside(f.Data) {
			kept++
		}
		got = append(got, f.Data...)
		frames = append(frames, f)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the frames' bytes differ from the write")
	}
	if kept < len(frames)-2 {
		t.Fatalf("%d of %d frames hold slices of the buffer", kept, len(frames))
	}
	// A kept frame split for a smaller packet keeps its bytes in order.
	f := frames[0]
	first, split := f.MaybeSplitOffFrame(500, protocol.Version1)
	if !split || first == nil || !bytes.Equal(append(bytes.Clone(first.Data), f.Data...), want[:len(first.Data)+len(f.Data)]) {
		t.Fatal("splitting a kept frame")
	}
	first.PutBack()
	for _, f := range frames {
		f.PutBack()
	}
	if !bytes.Equal(p, want) {
		t.Fatal("putting frames back changed the written buffer")
	}
	// After WriteKept, a plain Write copies again.
	s2, _ := newDeferStream(t)
	q := bytes.Repeat([]byte{9}, 5000)
	go func() { _, _ = s2.WriteKept(q[:10]); _, _ = s2.Write(q) }()
	for n := 0; n < 5010; {
		s2.mutex.Lock()
		f, _, _ := s2.popNewStreamFrameForPacket(1200, protocol.Version1)
		s2.mutex.Unlock()
		if f == nil {
			continue
		}
		if f.Offset >= 10 {
			a := uintptr(unsafe.Pointer(&f.Data[0]))
			if a >= uintptr(unsafe.Pointer(&q[0])) && a <= uintptr(unsafe.Pointer(&q[len(q)-1])) {
				t.Fatal("a plain Write's frame holds the caller's buffer")
			}
		}
		n += len(f.Data)
	}
}

var errShortKept = errors.New("WriteKept wrote less than the buffer")
