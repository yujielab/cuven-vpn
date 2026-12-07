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
	data []byte
	at   time.Time
	tag  uint8 // the pusher's tag (PushDataTag); bit 0 is PushDataMarked's mark
}

// ReuseBacking (client hot path, COST-1) makes a queue reuse its data array once it drains, instead of letting it
// go and allocating a new one on the next push; off is the former behaviour. Read per push.
var ReuseBacking atomic.Bool

func init() { ReuseBacking.Store(true) }

// Queue holds what waits for one writer: up to dataLimit data items and
// coverLimit cover items (capsules or envelopes; the queue does not look into
// them). A full queue drops the new item. Cover is taken only while no data
// waits, so it never delays data by more than the write in progress. It is
// safe for concurrent use by any number of producers and one writer.
type Queue struct {
	mu          sync.Mutex
	data        []item
	base        []item // the data array's start (ReuseBacking)
	holds       atomic.Int32
	cover       [][]byte
	dataBytes   int
	dataLimit   int
	coverLimit  int
	writingData bool
	wake        chan struct{}
	dequeued    chan struct{} // signalled when a data item leaves (Dequeued)
	now         func() time.Time

	// CoDel parameters and state, written by the writer under mu.
	target     time.Duration
	interval   time.Duration
	firstAbove time.Time
	dropNext   time.Time
	count      int
	lastCount  int
	dropping   bool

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
	q.mu.Unlock()
}

// PushData queues a data item. It reports false, keeping nothing, when the
// queue is full.
func (q *Queue) PushData(data []byte) bool { return q.PushDataMarked(data, false) }

// PushDataMarked is PushData with a mark that PopMarked returns with the item
// (the HTTP/3 carrier marks the envelopes that may use the datagram
// congestion-control bypass).
func (q *Queue) PushDataMarked(data []byte, mark bool) bool {
	var tag uint8
	if mark {
		tag = 1
	}
	return q.PushDataTag(data, tag)
}

// PushDataTag is PushData with a tag that PopTag returns with the item; bit 0 is PushDataMarked's mark, the other
// bits are the pusher's.
func (q *Queue) PushDataTag(data []byte, tag uint8) bool {
	q.mu.Lock()
	if len(q.data) >= q.dataLimit {
		q.mu.Unlock()
		q.overflow.Add(1)
		return false
	}
	it := item{data: data, at: q.now(), tag: tag}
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
	full := len(q.data) >= q.dataLimit
	q.mu.Unlock()
	if full {
		q.overflow.Add(1)
	}
	return full
}

// PushCover queues a cover item. It reports false when the cover queue is full.
func (q *Queue) PushCover(cover []byte) bool {
	q.mu.Lock()
	if len(q.cover) >= q.coverLimit {
		q.mu.Unlock()
		return false
	}
	q.cover = append(q.cover, cover)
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
			if len(buf) > start && len(q.data) > 0 && len(buf)+len(q.data[0].data) > limit {
				break
			}
			data, ok := q.dequeueLocked(now)
			if !ok {
				break
			}
			buf = append(buf, data.data...)
		}
		q.writingData = len(buf) > start
		if len(q.data) == 0 {
			for len(q.cover) > 0 && (len(buf) == start || len(buf)+len(q.cover[0]) <= limit) {
				buf = append(buf, popFront(&q.cover)...)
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

// PopTag is Pop that also returns a data item's tag (PushDataTag).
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
			c := popFront(&q.cover)
			q.mu.Unlock()
			return c, true, 0, true
		}
		q.mu.Unlock()
		select {
		case <-q.wake:
		case <-done:
			return nil, false, 0, false
		}
	}
}

// dequeueLocked is RFC 8289's dequeue: it returns the next data item that is
// not dropped, if any.
func (q *Queue) dequeueLocked(now time.Time) (item, bool) {
	data, okToDrop, got := q.doDequeueLocked(now)
	if !got {
		q.dropping = false
		return item{}, false
	}
	if q.dropping {
		if !okToDrop {
			q.dropping = false
		}
		for q.dropping && !now.Before(q.dropNext) {
			q.codel.Add(1)
			q.count++
			data, okToDrop, got = q.doDequeueLocked(now)
			if !got {
				q.dropping = false
				return item{}, false
			}
			if !okToDrop {
				q.dropping = false
			} else {
				q.dropNext = q.controlLaw(q.dropNext, q.count)
			}
		}
		return data, true
	}
	if okToDrop {
		q.codel.Add(1)
		data, _, got = q.doDequeueLocked(now)
		q.dropping = true
		delta := q.count - q.lastCount
		if delta > 1 && now.Sub(q.dropNext) < 16*q.interval {
			q.count = delta
		} else {
			q.count = 1
		}
		q.dropNext = q.controlLaw(now, q.count)
		q.lastCount = q.count
		if !got {
			return item{}, false
		}
	}
	return data, true
}

// doDequeueLocked removes the head data item and reports whether its sojourn
// time has stayed above Target for a whole Interval.
func (q *Queue) doDequeueLocked(now time.Time) (data item, okToDrop, got bool) {
	if len(q.data) == 0 {
		q.firstAbove = time.Time{}
		return item{}, false, false
	}
	head := q.data[0]
	q.data[0] = item{}
	q.data = q.data[1:]
	if len(q.data) == 0 {
		q.data = nil
	}
	q.dataBytes -= len(head.data)
	select {
	case q.dequeued <- struct{}{}:
	default:
	}
	sojourn := now.Sub(head.at)
	// The last item in the queue is never dropped (RFC 8289 §5.3: at most one
	// MTU in the queue).
	if sojourn < q.target || len(q.data) == 0 {
		q.firstAbove = time.Time{}
		return head, false, true
	}
	if q.firstAbove.IsZero() {
		q.firstAbove = now.Add(q.interval)
		return head, false, true
	}
	return head, !now.Before(q.firstAbove), true
}

func (q *Queue) controlLaw(t time.Time, count int) time.Time {
	return t.Add(time.Duration(float64(q.interval) / math.Sqrt(float64(count))))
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
	return q.writingData || len(q.data) > 0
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
