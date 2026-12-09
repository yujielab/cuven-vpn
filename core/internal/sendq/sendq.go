// Package sendq is the queue in front of a carrier's writer goroutine, on the
// client and on the relay: data items in order, a few cover items behind them,
// a hard cap, and CoDel (RFC 8289) on the data so that a standing queue never
// forms. A carrier that is slower than its input (a congestion window, a TCP
// socket, a throttled path) then turns the excess into early, spread-out loss
// that the inner TCP reacts to, instead of seconds of queueing delay that
// every other flow in the tunnel waits behind (BENCH7: 0.4-1.5 s one way).
package sendq

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// CoDel parameters. RFC 8289 recommends a 5 ms target and a 100 ms interval
// for the Internet, where the interval stands for the round trip of the flows
// through the queue. A tunnel's inner flows cross the whole carrier path
// (often 200-300 ms from China to a server abroad), so SetRTT widens the
// interval to the carrier's smoothed round trip and keeps the target at 5 %
// of it: dropping before the inner TCP could react only costs throughput.
const (
	Target      = 5 * time.Millisecond
	Interval    = 100 * time.Millisecond
	MaxInterval = time.Second
)

type item struct {
	data  []byte
	at    time.Time
	tag   uint8 // the pusher's tag (PushDataTag); bit 0 is PushDataMarked's mark
	start bool  // a flow-start item (Tag.Start): never dropped by CoDel, admitted past a full queue
}

// ReuseBacking (client hot path, COST-1) makes a queue reuse its data array once it drains, instead of letting it
// go and allocating a new one on the next push; off is the former behaviour. Read per push. FIFO mode only: fair
// mode keeps per-flow queues (flowsched.go).
var ReuseBacking atomic.Bool

func init() { ReuseBacking.Store(true) }

// codelState is one CoDel instance's state (RFC 8289): the whole queue's in FIFO mode, each flow's in fair mode.
type codelState struct {
	firstAbove time.Time
	dropNext   time.Time
	count      int
	lastCount  int
	dropping   bool
}

// Queue holds what waits for one writer: up to dataLimit data items and
// coverLimit cover items (capsules or envelopes; the queue does not look into
// them). A full queue drops the new item. Cover is taken only while no data
// waits, so it never delays data by more than the write in progress. It is
// safe for concurrent use by any number of producers and one writer.
type Queue struct {
	mu          sync.Mutex
	data        []item
	cover       [][]byte
	coverTags   []uint8 // each cover item's tag (PushCoverTag), parallel to cover
	dataBytes   int
	dataLimit   int
	coverLimit  int
	writingData bool
	wake        chan struct{}
	dequeued    chan struct{} // signalled when a data item leaves (Dequeued)
	now         func() time.Time
	base        []item // the data array's start (ReuseBacking)
	holds       atomic.Int32

	// CoDel parameters and state, written by the writer under mu.
	target   time.Duration
	share    float64 // SetTargetShare's share of the interval; 0: 1/20
	interval time.Duration
	cs       codelState

	// Fair mode (SetFair, flowsched.go): per-flow queues served by deficit round robin, new flows first, and a
	// flow-start lane ahead of them. data stays empty while fair is on; queued counts every data item.
	fair      bool
	queued    int
	prio      []item
	flows     map[uint64]*flowQueue
	newFlows  []*flowQueue
	oldFlows  []*flowQueue
	startSeen atomic.Uint64

	overflow atomic.Uint64
	codel    atomic.Uint64
}

// New returns an empty queue.
func New(dataLimit, coverLimit int) *Queue {
	return &Queue{
		dataLimit: dataLimit, coverLimit: coverLimit, wake: make(chan struct{}, 1), dequeued: make(chan struct{}, 1),
		now:    time.Now,
		target: Target, interval: Interval,
	}
}

// SetClock replaces the queue's clock; tests freeze it so CoDel never sees a
// standing queue. Call it before the queue is used.
func (q *Queue) SetClock(now func() time.Time) { q.now = now }

// SetRTT sets CoDel's interval to the carrier's smoothed round trip, within
// [Interval, MaxInterval], and the target to 5 % of it, at least Target. A
// zero rtt (unknown) keeps the defaults.
//
// Queueing on the path beyond this queue (a carrier window filling a
// bottleneck buffer) is not counted: the round trip's excess over its minimum
// would show it, but on cellular links it is mostly radio jitter, and the
// harness cannot emulate an outer TCP path to tell the two apart.
func (q *Queue) SetRTT(rtt time.Duration) {
	interval := min(max(rtt, Interval), MaxInterval)
	q.mu.Lock()
	q.interval = interval
	q.target = max(interval/20, Target)
	if q.share > 0 {
		q.target = max(time.Duration(float64(interval)*q.share), Target)
	}
	q.mu.Unlock()
}

// SetTargetShare sets the target to share of the interval (at least Target) from the next SetRTT on, in place of
// 5 %; 0 restores 5 %. solomon-goodput's clean-path switch (cuventransport/leanwire.go) raises it for the HTTPS/3
// session queue. Call it before the queue is used.
func (q *Queue) SetTargetShare(share float64) {
	q.mu.Lock()
	q.share = share
	q.mu.Unlock()
}

// PushData queues a data item. It reports false, keeping nothing, when the
// queue is full.
func (q *Queue) PushData(data []byte) bool { return q.PushDataMarked(data, false) }

// PushDataMarked is PushData with a mark that PopMarked returns with the item
// (the HTTP/3 carrier marks the envelopes that may use the datagram
// congestion-control bypass).
func (q *Queue) PushDataMarked(data []byte, mark bool) bool {
	return q.pushTagged(data, markBit(mark), Tag{})
}

// PushDataTag is PushData with a tag that PopTag returns with the item; bit 0 is PushDataMarked's mark, the other
// bits are the pusher's.
func (q *Queue) PushDataTag(data []byte, tag uint8) bool { return q.pushTagged(data, tag, Tag{}) }

func markBit(mark bool) uint8 {
	if mark {
		return 1
	}
	return 0
}

// PushDataTagged is PushDataMarked with the inner flow the item belongs to (Tag). A flow-start item is never
// dropped by CoDel and is admitted up to PrioLimit items past a full queue; in fair mode it is also served first.
// Without a tag (the zero Tag) it behaves as PushDataMarked.
func (q *Queue) PushDataTagged(data []byte, mark bool, tag Tag) bool {
	return q.pushTagged(data, markBit(mark), tag)
}

// PushDataTagBits is PushDataTagged with PushDataTag's tag bits (the client's sealed HTTP/3 datagrams).
func (q *Queue) PushDataTagBits(data []byte, bits uint8, tag Tag) bool {
	return q.pushTagged(data, bits, tag)
}

func (q *Queue) pushTagged(data []byte, bits uint8, tag Tag) bool {
	it := item{data: data, tag: bits, start: tag.Start}
	q.mu.Lock()
	it.at = q.now()
	if tag.Start {
		q.startSeen.Add(1)
	}
	if q.fair {
		ok := q.pushFairLocked(it, tag.Flow)
		q.mu.Unlock()
		if ok && q.holds.Load() == 0 {
			q.signal()
		}
		return ok
	}
	limit := q.dataLimit
	if it.start {
		limit += PrioLimit
	}
	if len(q.data) >= limit {
		q.mu.Unlock()
		q.overflow.Add(1)
		return false
	}
	if ReuseBacking.Load() && q.base != nil && len(q.data) < cap(q.base)/2 && len(q.data) == cap(q.data) {
		// The array's free room is all in front of the queue: move the queue back to its start.
		n := copy(q.base[:len(q.data)], q.data)
		clear(q.base[n:cap(q.base)])
		q.data = q.base[:n]
	} else if len(q.data) == 0 && ReuseBacking.Load() && q.base != nil {
		q.data = q.base[:0]
	}
	grow := len(q.data) == cap(q.data)
	q.data = append(q.data, it)
	if grow {
		q.base = q.data[:0]
	}
	q.dataBytes += len(data)
	q.mu.Unlock()
	if q.holds.Load() == 0 {
		q.signal()
	}
	return true
}

// Hold makes pushes skip the writer's wake until the matching Release, which wakes it once (COST-3 stage A: one
// wake per burst). Holds nest and may come from several goroutines.
func (q *Queue) Hold() { q.holds.Add(1) }

// Release ends a Hold and wakes the writer.
func (q *Queue) Release() {
	q.holds.Add(-1)
	q.signal()
}

// DataFull reports whether PushData would drop now (the data queue is at its limit). A sender that does work per
// item (sealing) checks it first and skips the work; the drop is counted as an overflow either way.
func (q *Queue) DataFull() bool {
	q.mu.Lock()
	// Fair mode drops from the longest flow, not the newcomer, so a new item is never refused up front.
	full := !q.fair && len(q.data) >= q.dataLimit
	q.mu.Unlock()
	if full {
		q.overflow.Add(1)
	}
	return full
}

// PushCover queues a cover item. It reports false when the cover queue is full.
func (q *Queue) PushCover(cover []byte) bool { return q.PushCoverTag(cover, 0) }

// PushCoverTag is PushCover with a tag that PopTag returns with the item (the writer decides from it which path the
// cover takes, as it does for data).
func (q *Queue) PushCoverTag(cover []byte, tag uint8) bool {
	q.mu.Lock()
	if len(q.cover) >= q.coverLimit {
		q.mu.Unlock()
		return false
	}
	q.cover = append(q.cover, cover)
	q.coverTags = append(q.coverTags, tag)
	q.mu.Unlock()
	if q.holds.Load() == 0 {
		q.signal()
	}
	return true
}

func (q *Queue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Next waits until items are queued, then appends to buf as many as fit in
// limit bytes (at least one): data in order, then cover if no data is left.
// It reports false once done is closed. The TCP carriers coalesce capsules
// with it.
func (q *Queue) Next(buf []byte, limit int, done <-chan struct{}) ([]byte, bool) {
	for {
		select {
		case <-done:
			return buf, false
		default:
		}
		q.mu.Lock()
		now := q.now()
		start := len(buf)
		for {
			if len(buf) > start && (q.fair || len(q.data) > 0 && len(buf)+len(q.data[0].data) > limit) {
				break // fair mode cannot peek the next item, so it coalesces nothing (its writers use Pop)
			}
			data, ok := q.dequeueLocked(now)
			if !ok {
				break
			}
			buf = append(buf, data.data...)
		}
		q.writingData = len(buf) > start
		if q.dataLenLocked() == 0 {
			for len(q.cover) > 0 && (len(buf) == start || len(buf)+len(q.cover[0]) <= limit) {
				buf = append(buf, q.popCoverLocked()...)
			}
		}
		q.mu.Unlock()
		if len(buf) > start {
			return buf, true
		}
		select {
		case <-q.wake:
		case <-done:
			return buf, false
		}
	}
}

// Pop waits until an item is queued and removes the oldest data item, or the
// oldest cover item when no data waits; cover reports which. It reports false
// once done is closed.
func (q *Queue) Pop(done <-chan struct{}) (data []byte, cover, ok bool) {
	data, cover, _, ok = q.PopMarked(done)
	return data, cover, ok
}

// PopMarked is Pop that also returns a data item's mark (PushDataMarked).
func (q *Queue) PopMarked(done <-chan struct{}) (data []byte, cover, mark, ok bool) {
	data, cover, tag, ok := q.PopTag(done)
	return data, cover, tag&1 != 0, ok
}

// PopTag is Pop that also returns the item's tag (PushDataTag, PushCoverTag).
func (q *Queue) PopTag(done <-chan struct{}) (data []byte, cover bool, tag uint8, ok bool) {
	for {
		select {
		case <-done:
			return nil, false, 0, false
		default:
		}
		q.mu.Lock()
		if d, got := q.dequeueLocked(q.now()); got {
			q.writingData = true
			q.mu.Unlock()
			return d.data, false, d.tag, true
		}
		if len(q.cover) > 0 {
			tag := q.coverTags[0]
			c := q.popCoverLocked()
			q.mu.Unlock()
			return c, true, tag, true
		}
		q.mu.Unlock()
		select {
		case <-q.wake:
		case <-done:
			return nil, false, 0, false
		}
	}
}

// dequeueLocked returns the next data item that is not dropped, if any: in fair mode by flowsched.go's
// scheduler, otherwise in order through the queue's one CoDel.
func (q *Queue) dequeueLocked(now time.Time) (item, bool) {
	if q.fair {
		return q.dequeueFairLocked(now)
	}
	return q.codelDequeueLocked(&q.cs, &q.data, now)
}

// codelDequeueLocked is RFC 8289's dequeue over the items in *queue with CoDel state c.
func (q *Queue) codelDequeueLocked(c *codelState, queue *[]item, now time.Time) (item, bool) {
	data, okToDrop, got := q.doDequeueLocked(c, queue, now)
	if !got {
		c.dropping = false
		return item{}, false
	}
	if c.dropping {
		if !okToDrop {
			c.dropping = false
		}
		for c.dropping && !now.Before(c.dropNext) {
			q.codel.Add(1)
			c.count++
			data, okToDrop, got = q.doDequeueLocked(c, queue, now)
			if !got {
				c.dropping = false
				return item{}, false
			}
			if !okToDrop {
				c.dropping = false
			} else {
				c.dropNext = q.controlLaw(c.dropNext, c.count)
			}
		}
		return data, true
	}
	if okToDrop {
		q.codel.Add(1)
		data, _, got = q.doDequeueLocked(c, queue, now)
		c.dropping = true
		delta := c.count - c.lastCount
		if delta > 1 && now.Sub(c.dropNext) < 16*q.interval {
			c.count = delta
		} else {
			c.count = 1
		}
		c.dropNext = q.controlLaw(now, c.count)
		c.lastCount = c.count
		if !got {
			return item{}, false
		}
	}
	return data, true
}

// doDequeueLocked removes the head item of *queue and reports whether its sojourn time has stayed above Target
// for a whole Interval. A flow-start item is never ok to drop.
func (q *Queue) doDequeueLocked(c *codelState, queue *[]item, now time.Time) (data item, okToDrop, got bool) {
	if len(*queue) == 0 {
		c.firstAbove = time.Time{}
		return item{}, false, false
	}
	head := (*queue)[0]
	(*queue)[0] = item{}
	*queue = (*queue)[1:]
	if len(*queue) == 0 {
		*queue = nil
	}
	q.dataBytes -= len(head.data)
	if q.fair {
		q.queued--
	}
	select {
	case q.dequeued <- struct{}{}:
	default:
	}
	sojourn := now.Sub(head.at)
	// The last item in the queue is never dropped (RFC 8289 §5.3: at most one
	// MTU in the queue).
	if sojourn < q.target || len(*queue) == 0 || head.start {
		c.firstAbove = time.Time{}
		return head, false, true
	}
	if c.firstAbove.IsZero() {
		c.firstAbove = now.Add(q.interval)
		return head, false, true
	}
	return head, !now.Before(c.firstAbove), true
}

func (q *Queue) controlLaw(t time.Time, count int) time.Time {
	return t.Add(time.Duration(float64(q.interval) / math.Sqrt(float64(count))))
}

// popCoverLocked removes the oldest cover item and its tag.
func (q *Queue) popCoverLocked() []byte {
	q.coverTags = q.coverTags[:copy(q.coverTags, q.coverTags[1:])]
	return popFront(&q.cover)
}

func popFront(queue *[][]byte) []byte {
	head := (*queue)[0]
	rest := copy(*queue, (*queue)[1:])
	(*queue)[rest] = nil
	*queue = (*queue)[:rest]
	return head
}

// RTTUpdate is how often a writer passes its carrier's round trip to SetRTT.
const RTTUpdate = time.Second

// Written reports that what Next or Pop returned was written.
func (q *Queue) Written() {
	q.mu.Lock()
	q.writingData = false
	q.mu.Unlock()
}

// Waiting reports data queued or being written.
func (q *Queue) Waiting() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.writingData || q.dataLenLocked() > 0
}

// CoverQueued returns the number of queued cover items.
func (q *Queue) CoverQueued() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.cover)
}

// DataQueued returns the number of queued data items.
func (q *Queue) DataQueued() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dataLenLocked()
}

// dataLenLocked returns the number of queued data items (q.mu held).
func (q *Queue) dataLenLocked() int {
	if q.fair {
		return q.queued
	}
	return len(q.data)
}

// Dequeued is signalled whenever a data item leaves the queue (written or dropped): a producer that keeps the
// queue shallow (the client's fair queue, internal/fq) waits on it for room.
func (q *Queue) Dequeued() <-chan struct{} { return q.dequeued }

// Drops returns the data items dropped so far because the queue was full and
// because CoDel dropped them.
func (q *Queue) Drops() (overflow, codel uint64) {
	return q.overflow.Load(), q.codel.Load()
}
