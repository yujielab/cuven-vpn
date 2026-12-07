package ackthin

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

type holdRig struct {
	mu    sync.Mutex
	sent  []uint32 // ack numbers (or flags<<24 marker for non-ACK packets) in send order
	clock time.Time
	h     *Holder
}

func newHoldRig(maxMerge int) *holdRig {
	r := &holdRig{clock: time.Unix(1000, 0)}
	r.h = NewHolder(2*time.Millisecond, maxMerge, func(p []byte) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.sent = append(r.sent, binary.BigEndian.Uint32(p[len(p)-12:]))
		return nil
	})
	r.h.now = func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.clock
	}
	r.h.SetSegment(1 << 20) // no byte target unless a test sets one
	return r
}

// advance moves the fake clock; the holder's timer goroutine reads it concurrently.
func (r *holdRig) advance(d time.Duration) {
	r.mu.Lock()
	r.clock = r.clock.Add(d)
	r.mu.Unlock()
}

func (r *holdRig) send(p ...[]byte) { _, _ = r.h.Shape(p, nil) }
func (r *holdRig) got() []uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uint32(nil), r.sent...)
}

func equalU32(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestHoldMergesBusyFlow(t *testing.T) {
	r := newHoldRig(4)
	defer r.h.Close()
	r.send(build(pure(1000))) // quiet flow: leaves at once
	r.advance(100 * time.Microsecond)
	r.send(build(pure(2000))) // held
	r.send(build(pure(3000))) // replaces
	r.send(build(pure(4000))) // replaces
	if got := r.got(); !equalU32(got, []uint32{1000}) {
		t.Fatalf("sent %v, want only the first", got)
	}
	r.send(build(pure(5000))) // fourth merged: leaves
	if got := r.got(); !equalU32(got, []uint32{1000, 5000}) {
		t.Fatalf("sent %v", got)
	}
	examined, held, merged := r.h.Counts()
	if examined != 5 || held != 1 || merged != 3 {
		t.Fatalf("counts %d %d %d", examined, held, merged)
	}
}

func TestHoldExpires(t *testing.T) {
	r := newHoldRig(8)
	r.send(build(pure(1000)))
	r.send(build(pure(2000)))
	r.advance(3 * time.Millisecond)
	deadline := time.Now().Add(time.Second)
	for len(r.got()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := r.got(); !equalU32(got, []uint32{1000, 2000}) {
		t.Fatalf("sent %v", got)
	}
	r.h.Close()
}

func TestHoldDuplicateAndDataFlush(t *testing.T) {
	r := newHoldRig(8)
	defer r.h.Close()
	r.send(build(pure(1000)))
	r.send(build(pure(2000))) // held
	r.send(build(pure(2000))) // duplicate: flushes the held one, leaves
	r.send(build(pure(3000))) // held
	data := pure(3000)
	data.payload, data.flags = 10, 0x18
	r.send(build(data)) // flushes 3000 first
	if got := r.got(); !equalU32(got, []uint32{1000, 2000, 2000, 3000, 0}) {
		t.Fatalf("sent %v", got)
	}
}

func TestHoldByteTarget(t *testing.T) {
	r := newHoldRig(8)
	defer r.h.Close()
	r.h.SetSegment(1000) // target 2000 or 3000 bytes
	r.send(build(pure(10000)))
	for a := uint32(11000); a <= 30000; a += 1000 {
		r.send(build(pure(a)))
	}
	got := r.got()
	// 20 ACKs after the first, one per 2 or 3: between 7 and 10 sent, each covering 2000 or 3000 bytes.
	if len(got) < 7 || len(got) > 11 {
		t.Fatalf("sent %v", got)
	}
	for i := 1; i < len(got); i++ {
		if d := got[i] - got[i-1]; d != 2000 && d != 3000 {
			t.Fatalf("sent %v: step %d", got, d)
		}
	}
}
