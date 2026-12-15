package sched

import (
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTest() (*Budget, *clock) {
	c := &clock{t: time.Unix(1000, 0)}
	b := NewBudget()
	b.now = c.now
	return b, c
}

type rec struct {
	u    int8
	inc  bool
	sets int
}

func (r *rec) set(u int8, inc bool) { r.u, r.inc, r.sets = u, inc, r.sets+1 }

// A flow's bytes leave in the head class, then the middle class, then bulk; every class is incremental.
func TestClasses(t *testing.T) {
	b, _ := newTest()
	var r rec
	f := b.NewFlow(r.set)
	if r.u != UrgencyHead || !r.inc {
		t.Fatalf("a new flow is at %d incremental=%v, want the head class", r.u, r.inc)
	}
	sent := 0
	write := func(n int) int8 {
		n = f.Chunk(n)
		f.Before(n)
		f.Done()
		sent += n
		return r.u
	}
	for sent < HeadBytes {
		if u := write(16 << 10); u != UrgencyHead {
			t.Fatalf("at %d bytes: urgency %d, want head", sent, u)
		}
	}
	for sent < MidBytes {
		if u := write(128 << 10); u != UrgencyMid {
			t.Fatalf("at %d bytes: urgency %d, want mid", sent, u)
		}
	}
	for range 4 {
		if u := write(128 << 10); u != UrgencyBulk {
			t.Fatalf("at %d bytes: urgency %d, want bulk", sent, u)
		}
	}
	if r.sets != 3 {
		t.Fatalf("SetPriority ran %d times, want once per class", r.sets)
	}
}

// Chunk cuts a write at the class bound, so no byte past the bound leaves ahead of its class.
func TestChunk(t *testing.T) {
	b, _ := newTest()
	f := b.NewFlow((&rec{}).set)
	if n := f.Chunk(128 << 10); n != HeadBytes {
		t.Fatalf("first chunk %d, want %d", n, HeadBytes)
	}
	f.Before(HeadBytes)
	if n := f.Chunk(4 << 20); n != MidBytes-HeadBytes {
		t.Fatalf("second chunk %d, want %d", n, MidBytes-HeadBytes)
	}
	f.Before(MidBytes - HeadBytes)
	if n := f.Chunk(4 << 20); n != 4<<20 {
		t.Fatalf("a bulk chunk was cut to %d", n)
	}
	var nilFlow *Flow
	if nilFlow.Chunk(5) != 5 || nilFlow.Urgency() != 0 {
		t.Fatal("a nil flow changes nothing")
	}
	nilFlow.Before(5)
}

// The order between flows: a new flow and a short one are ahead of a flow that has sent more.
func TestInteractiveFirst(t *testing.T) {
	b, _ := newTest()
	var bulk, page, fresh rec
	fb := b.NewFlow(bulk.set)
	for range 20 {
		fb.Before(128 << 10)
	}
	fp := b.NewFlow(page.set)
	fp.Before(HeadBytes)
	fp.Before(100 << 10)
	b.NewFlow(fresh.set)
	if !(fresh.u < page.u && page.u < bulk.u) {
		t.Fatalf("urgencies new=%d page=%d bulk=%d, want new < page < bulk", fresh.u, page.u, bulk.u)
	}
	if fresh.u <= 3 {
		t.Fatalf("a flow at urgency %d is not behind the session's stream (3)", fresh.u)
	}
}

// A kept connection's next request, after a pause, starts a new burst. A flow that keeps sending does not, however
// slowly its writes drain: the pause runs from the end of a write, and a write under way is not a pause.
func TestIdleReset(t *testing.T) {
	b, c := newTest()
	var r rec
	f := b.NewFlow(r.set)
	for range 20 {
		f.Before(128 << 10)
		c.t = c.t.Add(3 * IdleReset) // a slow path: the write blocks for longer than IdleReset
		f.Done()
		c.t = c.t.Add(IdleReset / 2) // the next bytes arrive from the origin
	}
	if r.u != UrgencyBulk {
		t.Fatalf("a slow flow that keeps sending is at %d, want bulk", r.u)
	}
	f.Before(128 << 10)
	c.t = c.t.Add(3 * IdleReset)
	if n := f.Chunk(1 << 20); n != 1<<20 || r.u != UrgencyBulk {
		t.Fatalf("a write under way was taken for a pause (chunk %d, urgency %d)", n, r.u)
	}
	f.Done()
	c.t = c.t.Add(IdleReset)
	if n := f.Chunk(1 << 20); n != HeadBytes {
		t.Fatalf("after a pause the chunk is %d, want %d", n, HeadBytes)
	}
	f.Before(1000)
	if r.u != UrgencyHead {
		t.Fatalf("after a pause the flow is at %d, want head", r.u)
	}
	var nilFlow *Flow
	nilFlow.Done()
}

// The starvation bound. Short flows arrive without end next to one bulk flow; whatever the interleaving, the bytes
// that left ahead of bulk are at most Credit + BulkEarn × the bytes that left at bulk urgency.
func TestBulkNeverStarves(t *testing.T) {
	b, _ := newTest()
	var bulkRec rec
	bulk := b.NewFlow(bulkRec.set)
	for range 20 {
		bulk.Before(128 << 10) // into the bulk class
	}
	b.mu.Lock()
	b.credit = Credit
	b.mu.Unlock()
	var ahead, behind int64
	// The framer serves the lower urgency first: a short flow's write always goes when it has one, the bulk flow
	// sends only when no write of this round was ahead of it.
	for round := range 20000 {
		var r rec
		f := b.NewFlow(r.set) // a new 32 KiB flow every round
		f.Before(32 << 10)
		if r.u < UrgencyBulk {
			ahead += 32 << 10
			continue
		}
		// The short flow is in the bulk class: it shares the round with the bulk flow, a write each.
		behind += 32 << 10
		bulk.Before(32 << 10)
		behind += 32 << 10
		if ahead > Credit+BulkEarn*behind {
			t.Fatalf("round %d: %d bytes ahead of bulk, bound %d", round, ahead, Credit+BulkEarn*behind)
		}
	}
	total := ahead + behind
	if share := float64(behind) / float64(total); share < 1.0/(1+BulkEarn)-0.01 {
		t.Fatalf("bulk-class share %.3f under endless short flows, want at least %.3f", share, 1.0/(1+BulkEarn))
	}
	if ahead == 0 {
		t.Fatal("no short flow ever went ahead")
	}
}

// With no bulk traffic the credit is spent once and never earned: flows then leave at bulk urgency, which costs
// nothing because nothing is behind them, and one bulk byte earns the head class back.
func TestCreditEarnedByBulk(t *testing.T) {
	b, _ := newTest()
	for range Credit/HeadBytes + 4 {
		f := b.NewFlow((&rec{}).set)
		f.Before(HeadBytes)
	}
	var r rec
	f := b.NewFlow(r.set)
	f.Before(1000)
	if r.u != UrgencyBulk {
		t.Fatalf("a flow without credit is at %d, want bulk", r.u)
	}
	var r2 rec
	g := b.NewFlow(r2.set)
	g.Before(1000)
	if r2.u != UrgencyHead {
		t.Fatalf("after bulk bytes earned credit a new flow is at %d, want head", r2.u)
	}
}

func TestNilBudget(t *testing.T) {
	var b *Budget
	if b.NewFlow(func(int8, bool) {}) != nil || NewBudget().NewFlow(nil) != nil {
		t.Fatal("a nil budget or setter gives a nil flow")
	}
}
