package cuventransport

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

// gateRead reads from g on a goroutine: the result, or nothing while the gate holds.
func gateRead(g io.Reader) <-chan []byte {
	out := make(chan []byte, 1)
	go func() {
		b := make([]byte, 4096)
		n, _ := g.Read(b)
		out <- b[:n]
	}()
	return out
}

// The early gate lets a leading TLS ClientHello record through before the handshake completes and holds every other
// byte until it does; a flight whose handshake never completes delivers nothing else.
func TestRomeEarlyGate(t *testing.T) {
	hello := append([]byte{0x16, 3, 1, 0, 64, 0x01, 0, 0, 60}, make([]byte, 60)...)
	behind := []byte{0x17, 3, 3, 0, 2, 7, 7}
	newGate := func(chunks ...[]byte) (*romeEarlyGate, chan struct{}, chan struct{}) {
		r, w := io.Pipe()
		go func() {
			for _, c := range chunks {
				_, _ = w.Write(c)
			}
			_ = w.Close()
		}()
		done, end := make(chan struct{}), make(chan struct{})
		return &romeEarlyGate{r: r, done: done, end: [2]<-chan struct{}{end, nil}}, done, end
	}
	held := func(c <-chan []byte) {
		t.Helper()
		select {
		case b := <-c:
			t.Fatalf("%d bytes passed before the handshake completed: %x", len(b), b)
		case <-time.After(50 * time.Millisecond):
		}
	}

	// A hello in two segments, with early data behind it in the second.
	g, done, _ := newGate(hello[:40], append(append([]byte(nil), hello[40:]...), behind...))
	if b := <-gateRead(g); !bytes.Equal(b, hello[:40]) {
		t.Fatalf("first segment: %x", b)
	}
	if b := <-gateRead(g); !bytes.Equal(b, hello[40:]) {
		t.Fatalf("second segment: %x", b)
	}
	next := gateRead(g)
	held(next)
	close(done)
	if b := <-next; !bytes.Equal(b, behind) {
		t.Fatalf("after the handshake: %x", b)
	}
	if n, err := g.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Fatalf("end of the uplink: %d %v", n, err)
	}

	// Plaintext waits whole, and arrives whole.
	g, done, _ = newGate([]byte("GET 1\n"))
	next = gateRead(g)
	held(next)
	close(done)
	if b := <-next; string(b) != "GET 1\n" {
		t.Fatalf("after the handshake: %q", b)
	}

	// A first read too short to tell is not a hello.
	g, done, _ = newGate(hello[:5], hello[5:])
	next = gateRead(g)
	held(next)
	close(done)
	if b := <-next; !bytes.Equal(b, hello[:5]) {
		t.Fatalf("after the handshake: %x", b)
	}

	// The flight's connection ends before its handshake completes (a replayed flight): nothing was delivered.
	g, _, end := newGate([]byte("POST /pay HTTP/1.1\r\n\r\n"))
	next = gateRead(g)
	held(next)
	close(end)
	if b := <-next; len(b) != 0 {
		t.Fatalf("%d bytes of a flight that never completed its handshake were delivered", len(b))
	}
	if _, err := g.Read(make([]byte, 8)); !errors.Is(err, errRomeEarlyGate) {
		t.Fatalf("read after the end: %v", err)
	}

	// An uplink that only ends (the CONNECT alone, then FIN) passes.
	g, _, _ = newGate()
	if n, err := g.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Fatalf("empty uplink: %d %v", n, err)
	}
}
