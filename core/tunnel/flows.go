package tunnel

import (
	"context"
	"io"
	"sync/atomic"
	"time"
)

const (
	tcpFlowLimit = 96
	// UDP flows share the previous limit of 64: DNS has its own pool so other
	// UDP traffic cannot starve name resolution, and the reverse.
	udpFlowLimit = 64
	dnsFlowLimit = 16

	// A TCP flow is only evicted for a new one after this much inactivity.
	tcpEvictIdle = 30 * time.Second
	// TCP admission runs in its own goroutine and can wait for an evicted
	// flow to finish. UDP admission runs on the packet input path, which only
	// waits briefly before dropping the new flow's first datagram.
	tcpEvictWait = time.Second
	udpEvictWait = 50 * time.Millisecond
)

// flowLimits bounds every class of relayed flow. udp is the limit for UDP
// flows other than DNS (destination port 53). Tests use smaller values.
type flowLimits struct {
	tcp, udp, dns              int
	tcpEvictIdle               time.Duration
	udpIdle, dnsIdle           time.Duration
	tcpEvictWait, udpEvictWait time.Duration
}

var defaultFlowLimits = flowLimits{
	tcp: tcpFlowLimit, udp: udpFlowLimit - dnsFlowLimit, dns: dnsFlowLimit,
	tcpEvictIdle: tcpEvictIdle,
	udpIdle:      udpIdleTimeout, dnsIdle: dnsIdleTimeout,
	tcpEvictWait: tcpEvictWait, udpEvictWait: udpEvictWait,
}

// flowPool holds the flows of one class. A flow keeps its slot until its
// goroutines have finished, so the limit also covers evicted flows that are
// still being torn down and the memory bound does not grow under churn.
// Fields are guarded by Tunnel.flowMu.
type flowPool struct {
	limit     int
	evictIdle time.Duration
	wait      time.Duration
	flows     map[*flow]struct{}
	// released is closed when a slot is freed. It is created on demand by a
	// waiting admission.
	released chan struct{}
}

func newFlowPool(limit int, evictIdle, wait time.Duration) flowPool {
	return flowPool{limit: limit, evictIdle: evictIdle, wait: wait, flows: make(map[*flow]struct{}, limit)}
}

// flow is one relayed TCP connection or UDP 4-tuple. Cancelling ctx stops it.
type flow struct {
	ctx    context.Context
	cancel context.CancelFunc
	pool   *flowPool
	epoch  time.Time
	// lastActive is the time of the latest payload in either direction,
	// measured on the monotonic clock from epoch.
	lastActive atomic.Int64
	evicted    bool // guarded by Tunnel.flowMu
}

func (f *flow) touch() { f.lastActive.Store(int64(time.Since(f.epoch))) }

// idleDeadline is the time at which the flow has been idle for idle.
func (f *flow) idleDeadline(idle time.Duration) time.Time {
	return f.epoch.Add(time.Duration(f.lastActive.Load()) + idle)
}

// beginFlow reserves a slot in pool and returns nil when the flow is rejected.
// At the limit it cancels the least recently active flow that has been idle
// for at least pool.evictIdle and waits up to pool.wait for a slot.
func (t *Tunnel) beginFlow(pool *flowPool) *flow {
	t.flowMu.Lock()
	defer t.flowMu.Unlock()
	var timeout <-chan time.Time
	evicted := false
	for t.ctx.Err() == nil {
		if len(pool.flows) < pool.limit {
			ctx, cancel := context.WithCancel(t.ctx)
			f := &flow{ctx: ctx, cancel: cancel, pool: pool, epoch: t.epoch}
			f.touch()
			pool.flows[f] = struct{}{}
			t.flows.Add(1)
			return f
		}
		// Each admission evicts at most one flow, so a burst of new flows
		// cannot tear down more flows than it creates.
		if !evicted {
			victim := pool.leastRecentlyActive(time.Since(t.epoch))
			if victim == nil {
				return nil
			}
			victim.evicted = true
			victim.cancel()
			evicted = true
		}
		if timeout == nil {
			timer := time.NewTimer(pool.wait)
			defer timer.Stop()
			timeout = timer.C
		}
		if pool.released == nil {
			pool.released = make(chan struct{})
		}
		released := pool.released
		expired := false
		t.flowMu.Unlock()
		select {
		case <-released:
		case <-timeout:
			expired = true
		case <-t.ctx.Done():
		}
		t.flowMu.Lock()
		if expired && len(pool.flows) >= pool.limit {
			return nil
		}
	}
	return nil
}

// leastRecentlyActive returns the flow that has been idle longest, or nil if
// no flow has been idle for at least pool.evictIdle.
func (pool *flowPool) leastRecentlyActive(now time.Duration) *flow {
	var victim *flow
	var oldest int64
	for f := range pool.flows {
		if f.evicted {
			continue
		}
		if active := f.lastActive.Load(); victim == nil || active < oldest {
			victim, oldest = f, active
		}
	}
	if victim == nil || now-time.Duration(oldest) < pool.evictIdle {
		return nil
	}
	return victim
}

// endFlow frees the slot. It must run after the flow's goroutines and
// resources have been released.
func (t *Tunnel) endFlow(f *flow) {
	f.cancel()
	t.flowMu.Lock()
	delete(f.pool.flows, f)
	if f.pool.released != nil {
		close(f.pool.released)
		f.pool.released = nil
	}
	t.flowMu.Unlock()
	t.flows.Done()
}

// activityReader records payload reads as flow activity.
type activityReader struct {
	reader io.Reader
	flow   *flow
}

func (r activityReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.flow.touch()
	}
	return n, err
}
