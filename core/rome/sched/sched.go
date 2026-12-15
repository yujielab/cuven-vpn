// Package sched is Cuven Rome's flow scheduling on carrier Q (switch "sched", built in): interactive first. A QUIC
// connection carries every flow of a session, and its framer serves the streams of one urgency round-robin, so a
// page's small objects and a new connection's first bytes used to wait their turn behind every bulk transfer. Here
// each flow's stream starts ahead of bulk and falls behind as it sends more (least attained service):
//
//   - the first HeadBytes of a burst leave at UrgencyHead, ahead of everything but the session's own stream;
//   - up to MidBytes at UrgencyMid;
//   - the rest at UrgencyBulk.
//
// Streams of one urgency share the connection round-robin, a frame each (quic-go's incremental scheduling), so bulk
// flows stay fair among themselves. A flow that had nothing to send for IdleReset starts a new burst: a request on
// a kept connection is as interactive as one on a new connection. The pause runs from the end of the last write
// (Done), not its start: a write blocks while the stream drains, so a slow bulk flow is never taken for idle.
//
// The bulk class never starves. Bytes sent ahead of it spend a per-connection credit, which bytes sent at
// UrgencyBulk earn back at BulkEarn to one, and a flow that finds no credit sends at UrgencyBulk for that write.
// What this guarantees, exactly: over any period, the bytes sent ahead of the bulk class are at most
// Credit + BulkEarn × the bytes sent at UrgencyBulk, so beyond the first Credit bytes the bulk class has at least
// 1/(1+BulkEarn) of what is sent. That class is shared round-robin by long transfers and by flows demoted for lack
// of credit (their bytes earn credit too), so one long transfer's own share can be below that fraction when many
// demoted flows share the class with it; it is never shut out.
//
// The order is inside the encryption: the packets' sizes, count and pacing are the congestion controller's and do
// not change. Only which flow's bytes a packet carries does.
package sched

import (
	"sync"
	"time"
)

// Switch is the name of the built-in switch (core/rome/exp); "sched=off" turns the scheduling off (lab only).
const Switch = "sched"

// Urgencies (RFC 9218: lower is sooner). The session's stream and every stream this package does not touch stay at
// quic-go's default, 3: the control capsules and UDP capsules go first.
const (
	UrgencyHead int8 = 4
	UrgencyMid  int8 = 5
	UrgencyBulk int8 = 6
)

// The classes' bounds and the starvation bound's parameters.
const (
	HeadBytes = 64 << 10
	MidBytes  = 1 << 20
	IdleReset = 500 * time.Millisecond
	Credit    = 2 << 20
	BulkEarn  = 3
)

// Budget is one connection's credit for bytes sent ahead of bulk. The zero value is not usable: NewBudget.
type Budget struct {
	mu     sync.Mutex
	credit int64
	now    func() time.Time
}

// NewBudget returns a connection's budget, full.
func NewBudget() *Budget { return &Budget{credit: Credit, now: time.Now} }

// take spends n bytes of credit; false when there is not that much (nothing is spent then).
func (b *Budget) take(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.credit < n {
		return false
	}
	b.credit -= n
	return true
}

// earn credits n bulk bytes.
func (b *Budget) earn(n int64) {
	b.mu.Lock()
	b.credit = min(Credit, b.credit+BulkEarn*n)
	b.mu.Unlock()
}

// Flow is one flow's place in the order. Its methods are for the one goroutine that writes the flow's stream (or
// callers that hold the flow's write lock). A nil *Flow does nothing: carrier T and the switch turned off.
type Flow struct {
	b    *Budget
	set  func(urgency int8, incremental bool)
	sent int64     // bytes of the current burst
	last time.Time // when the last write returned (the flow's start, before any)
	busy bool      // a write is under way: not idle, however long it takes
	cur  int8
}

// NewFlow returns the scheduling state of a flow whose stream takes its priority with set (quic-go's
// Stream.SetPriority), and puts the stream in the head class. A nil budget or set returns nil.
func (b *Budget) NewFlow(set func(urgency int8, incremental bool)) *Flow {
	if b == nil || set == nil {
		return nil
	}
	f := &Flow{b: b, set: set, last: b.now()}
	f.apply(UrgencyHead)
	return f
}

func (f *Flow) apply(u int8) {
	if f.cur != u {
		f.cur = u
		f.set(u, true)
	}
}

// class is the urgency of a burst that has sent n bytes.
func class(n int64) int8 {
	switch {
	case n < HeadBytes:
		return UrgencyHead
	case n < MidBytes:
		return UrgencyMid
	}
	return UrgencyBulk
}

// Before is called before n bytes are written to the stream: it sets the urgency they leave with. Done follows
// the write. A write that
// crosses a class bound leaves at the class it starts in, so callers that write large buffers should cut the first
// write of a burst at HeadBytes (Chunk).
func (f *Flow) Before(n int) {
	if f == nil || n <= 0 {
		return
	}
	if f.idle() {
		f.sent = 0
	}
	f.busy = true
	u := class(f.sent)
	if u != UrgencyBulk && !f.b.take(int64(n)) {
		u = UrgencyBulk // no credit: bulk's share comes first
		f.apply(u)
		f.b.earn(int64(n))
		f.sent += int64(n)
		return
	}
	if u == UrgencyBulk {
		f.b.earn(int64(n))
	}
	f.apply(u)
	f.sent += int64(n)
}

// idle reports whether the flow had nothing to send for IdleReset.
func (f *Flow) idle() bool { return !f.busy && f.b.now().Sub(f.last) >= IdleReset }

// Done is called when the write announced with Before has returned.
func (f *Flow) Done() {
	if f == nil {
		return
	}
	f.busy = false
	f.last = f.b.now()
}

// Chunk returns how many of n bytes the next write should carry so that it does not cross a class bound.
func (f *Flow) Chunk(n int) int {
	if f == nil {
		return n
	}
	sent := f.sent
	if f.idle() {
		sent = 0
	}
	switch {
	case sent < HeadBytes:
		return int(min(int64(n), HeadBytes-sent))
	case sent < MidBytes:
		return int(min(int64(n), MidBytes-sent))
	}
	return n
}

// Urgency is the flow's current urgency (0 for a nil flow).
func (f *Flow) Urgency() int8 {
	if f == nil {
		return 0
	}
	return f.cur
}
