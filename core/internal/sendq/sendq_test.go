package sendq

import (
	"bytes"
	"testing"
	"time"
)

// fakeClock is a clock the test moves.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newTestQueue(dataLimit, coverLimit int) (*Queue, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	q := New(dataLimit, coverLimit)
	q.now = clock.now
	return q, clock
}

// Pop returns data before cover, each in order; full queues drop the new item;
// Waiting reports data from push until written.
func TestPopOrderAndLimits(t *testing.T) {
	q, _ := newTestQueue(2, 1)
	if !q.PushCover([]byte{0xc0}) || q.PushCover([]byte{0xc1}) {
		t.Fatal("cover queue limit not kept")
	}
	if !q.PushData([]byte{1}) || !q.PushData([]byte{2}) || q.PushData([]byte{3}) {
		t.Fatal("data queue limit not kept")
	}
	if overflow, _ := q.Drops(); overflow != 1 {
		t.Fatalf("overflow drops %d, want 1", overflow)
	}
	done := make(chan struct{})
	var order []byte
	for _, wantCover := range []bool{false, false, true} {
		data, cover, ok := q.Pop(done)
		if !ok || cover != wantCover {
			t.Fatalf("pop: %x cover %v ok %v, want cover %v", data, cover, ok, wantCover)
		}
		if !cover && !q.Waiting() {
			t.Fatal("data being written is not reported")
		}
		order = append(order, data...)
		q.Written()
	}
	if want := []byte{1, 2, 0xc0}; !bytes.Equal(order, want) {
		t.Fatalf("popped %x, want %x", order, want)
	}
	if q.Waiting() {
		t.Fatal("waiting reported after everything was written")
	}
	go func() {
		time.Sleep(10 * time.Millisecond)
		q.PushData([]byte{4})
	}()
	if data, cover, ok := q.Pop(done); !ok || cover || !bytes.Equal(data, []byte{4}) {
		t.Fatalf("pop after waiting: %x cover %v ok %v", data, cover, ok)
	}
	close(done)
	if _, _, ok := q.Pop(done); ok {
		t.Fatal("pop returned after done closed")
	}
}

// Next coalesces data up to the limit (at least one item), then cover once no
// data is left.
func TestNextCoalesces(t *testing.T) {
	q, _ := newTestQueue(8, 4)
	for _, v := range []byte{1, 2, 3} {
		q.PushData(bytes.Repeat([]byte{v}, 4))
	}
	q.PushCover([]byte{0xc0, 0xc0})
	done := make(chan struct{})
	buf, ok := q.Next(nil, 8, done)
	if !ok || !bytes.Equal(buf, []byte{1, 1, 1, 1, 2, 2, 2, 2}) {
		t.Fatalf("first write %x", buf)
	}
	q.Written()
	buf, ok = q.Next(nil, 8, done)
	if !ok || !bytes.Equal(buf, []byte{3, 3, 3, 3, 0xc0, 0xc0}) {
		t.Fatalf("second write %x", buf)
	}
	// An item larger than the limit still goes, alone.
	q.PushData(bytes.Repeat([]byte{9}, 20))
	if buf, _ = q.Next(nil, 8, done); len(buf) != 20 {
		t.Fatalf("oversized item: %d bytes", len(buf))
	}
}

// A burst that drains within the interval loses nothing, however long its
// items waited.
func TestCoDelKeepsBursts(t *testing.T) {
	q, clock := newTestQueue(1024, 4)
	for i := range 500 {
		q.PushData([]byte{byte(i)})
	}
	done := make(chan struct{})
	for range 500 {
		clock.t = clock.t.Add(150 * time.Microsecond) // 75 ms to drain: under the interval
		if _, _, ok := q.Pop(done); !ok {
			t.Fatal("pop failed")
		}
	}
	if _, codel := q.Drops(); codel != 0 {
		t.Fatalf("CoDel dropped %d items of a burst", codel)
	}
}

// A standing queue (the writer drains as fast as items arrive, but a second's
// backlog never clears) is cut: drops start after one interval above target,
// come faster while it persists, and stop once the sojourn falls below target.
func TestCoDelCutsAStandingQueue(t *testing.T) {
	q, clock := newTestQueue(4096, 4)
	done := make(chan struct{})
	// 1000 items queued at once, then one new item per pop: the queue length
	// stays about 1000 and each item waits about 1000 pops.
	for i := range 1000 {
		q.PushData([]byte{byte(i)})
	}
	var dropsAt []time.Duration
	start := clock.t
	_, before := q.Drops()
	for range 2000 {
		clock.t = clock.t.Add(time.Millisecond)
		q.PushData([]byte{0})
		if _, _, ok := q.Pop(done); !ok {
			t.Fatal("pop failed")
		}
		if _, codel := q.Drops(); codel != before {
			dropsAt = append(dropsAt, clock.t.Sub(start))
			before = codel
		}
	}
	if len(dropsAt) < 10 {
		t.Fatalf("only %d drop events against a standing queue", len(dropsAt))
	}
	if dropsAt[0] < Interval {
		t.Fatalf("first drop after %v, before one interval", dropsAt[0])
	}
	first := dropsAt[1] - dropsAt[0]
	last := dropsAt[len(dropsAt)-1] - dropsAt[len(dropsAt)-2]
	if last >= first {
		t.Fatalf("drop spacing did not shrink: first %v, last %v", first, last)
	}
	// Each drop removes one item and the input stays one per pop, so the
	// queue shrinks until the sojourn time is under target; then it stops.
	for range 5000 {
		clock.t = clock.t.Add(time.Millisecond)
		q.PushData([]byte{0})
		q.Pop(done)
	}
	_, settled := q.Drops()
	for range 1000 {
		clock.t = clock.t.Add(time.Millisecond)
		q.PushData([]byte{0})
		q.Pop(done)
	}
	if _, after := q.Drops(); after != settled {
		t.Fatalf("CoDel still dropping once the queue was gone: %d more", after-settled)
	}
	if n := q.DataQueued(); n > 5 {
		t.Fatalf("standing queue of %d items left", n)
	}
}

// The only item in the queue is never dropped, however old.
func TestCoDelKeepsTheLastItem(t *testing.T) {
	q, clock := newTestQueue(16, 4)
	done := make(chan struct{})
	for range 50 {
		q.PushData([]byte{1})
		clock.t = clock.t.Add(time.Second)
		if data, _, ok := q.Pop(done); !ok || len(data) != 1 {
			t.Fatal("lone item dropped")
		}
	}
}

// SetRTT widens CoDel's interval to the carrier's round trip: a backlog that
// would be cut after 100 ms on a short path lasts a whole 300 ms round trip
// before the first drop, and the target scales with it.
func TestSetRTTWidensTheInterval(t *testing.T) {
	q, clock := newTestQueue(4096, 4)
	q.SetRTT(300 * time.Millisecond)
	done := make(chan struct{})
	for i := range 1000 {
		q.PushData([]byte{byte(i)})
	}
	start := clock.t
	for range 2000 {
		clock.t = clock.t.Add(time.Millisecond)
		q.PushData([]byte{0})
		q.Pop(done)
		if _, codel := q.Drops(); codel > 0 {
			if waited := clock.t.Sub(start); waited < 300*time.Millisecond {
				t.Fatalf("first drop after %v, before one 300 ms interval", waited)
			}
			return
		}
	}
	t.Fatal("no drop against a standing queue")
}

// A round trip outside [Interval, MaxInterval] is clamped.
func TestSetRTTClamps(t *testing.T) {
	q, _ := newTestQueue(16, 4)
	q.SetRTT(time.Millisecond)
	if q.interval != Interval || q.target != Target {
		t.Fatalf("short rtt: interval %v target %v", q.interval, q.target)
	}
	q.SetRTT(time.Minute)
	if q.interval != MaxInterval || q.target != MaxInterval/20 {
		t.Fatalf("long rtt: interval %v target %v", q.interval, q.target)
	}
}

// PushDataMarked's mark comes back with its item, through CoDel's dequeue;
// PushData's items are unmarked.
func TestPopMarked(t *testing.T) {
	q := New(8, 8)
	q.PushDataMarked([]byte{1}, true)
	q.PushData([]byte{2})
	q.PushDataMarked([]byte{3}, true)
	q.PushCover([]byte{4})
	done := make(chan struct{})
	for _, want := range []struct {
		b           byte
		cover, mark bool
	}{{1, false, true}, {2, false, false}, {3, false, true}, {4, true, false}} {
		data, cover, mark, ok := q.PopMarked(done)
		if !ok || data[0] != want.b || cover != want.cover || mark != want.mark {
			t.Fatalf("got %v cover %v mark %v, want %+v", data, cover, mark, want)
		}
	}
}

// SetTargetShare moves the target with the RTT: a standing queue of 20 ms is cut at sendq's 5 % of a 100 ms RTT
// (5 ms) and kept at a quarter of it (25 ms); 0 restores 5 %.
func TestCoDelTargetShare(t *testing.T) {
	run := func(share float64) uint64 {
		q, clock := newTestQueue(4096, 4)
		q.SetTargetShare(share)
		q.SetRTT(100 * time.Millisecond)
		done := make(chan struct{})
		for range 20 { // 20 items, one popped and one pushed per millisecond: each waits 20 ms
			q.PushData([]byte{0})
		}
		for range 2000 {
			clock.t = clock.t.Add(time.Millisecond)
			q.PushData([]byte{0})
			if _, _, ok := q.Pop(done); !ok {
				t.Fatal("pop failed")
			}
		}
		_, codel := q.Drops()
		return codel
	}
	if d := run(0); d == 0 {
		t.Fatal("a 20 ms standing queue was not cut at 5 % of 100 ms")
	}
	if d := run(0.25); d != 0 {
		t.Fatalf("a 20 ms standing queue was cut %d times at a 25 ms target", d)
	}
	if d := run(0.1); d == 0 {
		t.Fatal("a 20 ms standing queue was not cut at a 10 ms target")
	}
}
