package mobile

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// idleTunnel is a packetTunnel with local idle (wg.Tunnel's InnerIdle and WaitInner), driven by the test.
type idleTunnel struct {
	mu     sync.Mutex
	idle   bool
	since  time.Time
	wake   chan struct{}
	waits  atomic.Int64
	resume time.Time
}

func (t *idleTunnel) WritePacket([]byte) error { return nil }
func (t *idleTunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (t *idleTunnel) TryReadPacket() []byte { return nil }
func (t *idleTunnel) Close() error          { return nil }

func (t *idleTunnel) InnerIdle() (bool, time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.idle, t.since
}

func (t *idleTunnel) WaitInner(ctx context.Context) time.Time {
	t.waits.Add(1)
	t.mu.Lock()
	wake := t.wake
	t.mu.Unlock()
	select {
	case <-wake:
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.resume
	case <-ctx.Done():
		return time.Time{}
	}
}

// TestSamplerSuspendsWhileIdle (DESIGN19 COST-5a): the receive sampler stops ticking while the tunnel is idle and
// resumes on inner activity, dating the packets counted next at that activity, never at the sample before the idle
// period (the idle time is never shortened, nor stretched past the activity). Its wake-ups while idle drop from one
// per interval to none.
func TestSamplerSuspendsWhileIdle(t *testing.T) {
	const interval = 5 * time.Millisecond
	tun := &idleTunnel{idle: true, wake: make(chan struct{})}
	var count atomic.Uint64
	var samples atomic.Int64
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	closed := make(chan struct{})
	s := &session{ctx: ctx, tunnel: tun, closed: closed, received: func() uint64 { samples.Add(1); return count.Load() }}
	s.clock.reset(time.Now(), 0)
	done := make(chan struct{})
	go func() { defer close(done); s.sampleReceived(interval) }()
	time.Sleep(200 * time.Millisecond) // 40 intervals while idle
	if n := samples.Load(); n > 2 || tun.waits.Load() != 1 {
		t.Fatalf("%d samples and %d waits while idle: the sampler kept ticking", n, tun.waits.Load())
	}
	// Inner activity: a packet arrives at at, the tunnel stops being idle and wakes the sampler.
	at := time.Now()
	count.Store(1)
	tun.mu.Lock()
	tun.idle, tun.resume = false, at
	close(tun.wake)
	tun.mu.Unlock()
	time.Sleep(4 * interval)
	if got := s.clock.idle(time.Now()); got > time.Since(at)+time.Millisecond {
		t.Fatalf("idle %v after a packet %v ago: dated before the activity", got, time.Since(at))
	}
	if samples.Load() < 3 {
		t.Fatal("the sampler did not resume")
	}
	close(closed)
	<-done
}

// TestSamplerWithoutIdleKeepsTicking: a transport without local idle (HY2) is sampled as before.
func TestSamplerWithoutIdleKeepsTicking(t *testing.T) {
	var samples atomic.Int64
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	closed := make(chan struct{})
	s := &session{ctx: ctx, closed: closed, received: func() uint64 { samples.Add(1); return 0 }}
	s.clock.reset(time.Now(), 0)
	done := make(chan struct{})
	go func() { defer close(done); s.sampleReceived(5 * time.Millisecond) }()
	time.Sleep(100 * time.Millisecond)
	close(closed)
	<-done
	if n := samples.Load(); n < 10 {
		t.Fatalf("%d samples in 20 intervals", n)
	}
}
