package cover

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"
)

// DelayQueue is the most packets a delay line holds; Push blocks beyond it.
const DelayQueue = 256

type delayed struct {
	at      time.Time
	payload []byte
}

// DelayLine is the order-preserving jitter of 强: packet i leaves at
// max(release(i-1), arrival(i) + U[0, max]), so order is kept, each packet
// waits at most max longer than the one before it, and throughput is
// unchanged. It holds at most DelayQueue packets; Push blocks while it is
// full, so real data is delayed, never dropped. It is safe for concurrent
// use.
type DelayLine struct {
	max   time.Duration
	slots chan struct{}
	done  chan struct{}
	wake  chan struct{}

	mu        sync.Mutex
	rng       *rand.Rand
	queue     []delayed
	last      time.Time
	closed    bool
	closeOnce sync.Once
}

// NewDelayLine returns a delay line adding up to max; r is owned by it.
func NewDelayLine(max time.Duration, r *rand.Rand) *DelayLine {
	return &DelayLine{
		max:   max,
		rng:   r,
		slots: make(chan struct{}, DelayQueue),
		done:  make(chan struct{}),
		wake:  make(chan struct{}, 1),
	}
}

// Push copies payload and queues it. It blocks while the line is full and
// reports false, keeping nothing, once the line is closed.
func (d *DelayLine) Push(now time.Time, payload []byte) bool {
	select {
	case <-d.done:
		return false
	default:
	}
	select {
	case d.slots <- struct{}{}:
	case <-d.done:
		return false
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false
	}
	at := now.Add(Uniform(d.rng, 0, d.max))
	if at.Before(d.last) {
		at = d.last
	}
	d.last = at
	d.queue = append(d.queue, delayed{at: at, payload: append([]byte(nil), payload...)})
	first := len(d.queue) == 1
	d.mu.Unlock()
	if first {
		select {
		case d.wake <- struct{}{}:
		default:
		}
	}
	return true
}

// Len returns the number of queued packets.
func (d *DelayLine) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queue)
}

// Next returns the release time of the oldest packet.
func (d *DelayLine) Next() (time.Time, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.queue) == 0 {
		return time.Time{}, false
	}
	return d.queue[0].at, true
}

// Pop removes and returns the packets due at now, oldest first.
func (d *DelayLine) Pop(now time.Time) [][]byte {
	d.mu.Lock()
	n := 0
	for n < len(d.queue) && !d.queue[n].at.After(now) {
		n++
	}
	if n == 0 {
		d.mu.Unlock()
		return nil
	}
	out := make([][]byte, n)
	for i := range n {
		out[i] = d.queue[i].payload
	}
	d.queue = append(d.queue[:0], d.queue[n:]...)
	d.mu.Unlock()
	for range n {
		<-d.slots
	}
	return out
}

// Close drops every queued packet and releases blocked Push calls.
func (d *DelayLine) Close() {
	d.closeOnce.Do(func() { close(d.done) })
	d.mu.Lock()
	d.closed = true
	d.queue = nil
	d.mu.Unlock()
}

// Run releases packets through release at their release times until ctx
// ends, then closes the line. now is the clock (time.Now in production).
func (d *DelayLine) Run(ctx context.Context, now func() time.Time, release func([]byte)) {
	defer d.Close()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		for _, payload := range d.Pop(now()) {
			release(payload)
		}
		wait := time.Hour
		if at, ok := d.Next(); ok {
			wait = max(at.Sub(now()), 0)
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-d.wake:
		}
	}
}
