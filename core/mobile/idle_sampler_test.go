package mobile

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// idleTunnel is a packetTunnel in local idle (wg.Tunnel's InnerIdle and WaitInner): no inner packet crosses.
type idleTunnel struct{}

func (idleTunnel) WritePacket([]byte) error { return nil }
func (idleTunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (idleTunnel) TryReadPacket() []byte                   { return nil }
func (idleTunnel) Close() error                            { return nil }
func (idleTunnel) InnerIdle() (bool, time.Time)            { return true, time.Now().Add(-time.Hour) }
func (idleTunnel) WaitInner(ctx context.Context) time.Time { <-ctx.Done(); return time.Time{} }

// TestIdleSecondsDuringLocalIdle (R5, COST-5a): while no inner packet crosses for longer than the local idle limit,
// the relay's acknowledgements keep arriving, and IdleSeconds' contract (time since the last packet of any kind)
// holds: the receive clock stays within one ack interval plus one sampling interval. Stopping the sampler during
// local idle let it grow without bound, and app's 唤醒后立即重连 then redialled healthy connections.
func TestIdleSecondsDuringLocalIdle(t *testing.T) {
	const interval, ackEvery = 5 * time.Millisecond, 20 * time.Millisecond
	var count atomic.Uint64
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	closed := make(chan struct{})
	s := &session{ctx: ctx, tunnel: idleTunnel{}, closed: closed, received: count.Load}
	s.clock.reset(time.Now(), 0)
	done := make(chan struct{})
	go func() { defer close(done); s.sampleReceived(interval) }()
	stop := time.Now().Add(300 * time.Millisecond) // 15 ack intervals, all of them idle
	var worst time.Duration
	for time.Now().Before(stop) {
		count.Add(1) // an ack of a keep-alive
		time.Sleep(ackEvery)
		if got := s.clock.idle(time.Now()); got > worst {
			worst = got
		}
	}
	close(closed)
	<-done
	if margin := ackEvery + 2*interval + 10*time.Millisecond; worst > margin {
		t.Fatalf("receive clock reached %v with an ack every %v (limit %v)", worst, ackEvery, margin)
	}
}

// TestSamplerKeepsTicking: the sampler runs whatever the transport (HY2 has no local idle).
func TestSamplerKeepsTicking(t *testing.T) {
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
