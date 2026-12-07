package mobile

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReceiveClock(t *testing.T) {
	start := time.Now()
	at := func(d time.Duration) time.Time { return start.Add(d) }
	var clock receiveClock
	clock.reset(start, 5)
	if idle := clock.idle(at(2500 * time.Millisecond)); idle != 2500*time.Millisecond {
		t.Fatalf("idle %v after start, want 2.5s", idle)
	}
	// An unchanged count is no packet.
	clock.observe(at(5*time.Second), 5)
	if idle := clock.idle(at(6 * time.Second)); idle != 6*time.Second {
		t.Fatalf("idle %v without new packets, want 6s", idle)
	}
	// New packets arrived after the previous sample, at 5 s at the earliest.
	clock.observe(at(10*time.Second), 7)
	if idle := clock.idle(at(10 * time.Second)); idle != 5*time.Second {
		t.Fatalf("idle %v after new packets, want 5s", idle)
	}
	// A stale, smaller count is no packet either.
	clock.observe(at(11*time.Second), 6)
	clock.observe(at(12*time.Second), 7)
	if idle := clock.idle(at(12 * time.Second)); idle != 7*time.Second {
		t.Fatalf("idle %v after a smaller count, want 7s", idle)
	}
	// A sample taken long after the previous one, as after the device
	// slept, dates new packets at the previous sample: the silent period
	// is not hidden.
	clock.observe(at(10*time.Minute), 8)
	if idle := clock.idle(at(10 * time.Minute)); idle != 10*time.Minute-12*time.Second {
		t.Fatalf("idle %v after a long gap, want the gap", idle)
	}
	// A time before the estimate, for example from a wall clock set back,
	// is measured on the monotonic clock and never negative.
	if idle := clock.idle(at(time.Second)); idle != 0 {
		t.Fatalf("idle %v before the last packet, want 0", idle)
	}
}

// countingTunnel is a packet tunnel that reports liveness like *wg.Tunnel.
type countingTunnel struct {
	*queueTunnel
	packets atomic.Uint64
	closed  chan struct{}
	once    sync.Once
}

func newCountingTunnel() *countingTunnel {
	return &countingTunnel{queueTunnel: newQueueTunnel(), closed: make(chan struct{})}
}

func (c *countingTunnel) PacketsReceived() uint64 { return c.packets.Load() }
func (c *countingTunnel) Done() <-chan struct{}   { return c.closed }
func (c *countingTunnel) fail()                   { c.once.Do(func() { close(c.closed) }) }

func shortenReceiveSampling(t *testing.T, interval time.Duration) {
	t.Helper()
	restore := receiveSampleInterval
	receiveSampleInterval = interval
	t.Cleanup(func() { receiveSampleInterval = restore })
}

func TestIdleSecondsLifecycle(t *testing.T) {
	shortenReceiveSampling(t, 20*time.Millisecond)
	engine, tun := NewEngine(), newCountingTunnel()
	defer engine.Stop()
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds before Start = %d, want -1", idle)
	}
	open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
	if err := engine.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	if idle := engine.IdleSeconds(); idle != 0 {
		t.Fatalf("IdleSeconds right after Start = %d, want 0", idle)
	}

	// Packets arriving every 100 ms keep the idle time below one second.
	for range 15 {
		tun.packets.Add(1)
		time.Sleep(100 * time.Millisecond)
		if idle := engine.IdleSeconds(); idle != 0 {
			t.Fatalf("IdleSeconds = %d while packets arrive", idle)
		}
	}
	// Without packets the idle time grows in whole seconds.
	time.Sleep(1100 * time.Millisecond)
	if idle := engine.IdleSeconds(); idle < 1 || idle > 3 {
		t.Fatalf("IdleSeconds = %d after 1.1 s without packets, want 1", idle)
	}
	tun.packets.Add(1)
	time.Sleep(100 * time.Millisecond)
	if idle := engine.IdleSeconds(); idle != 0 {
		t.Fatalf("IdleSeconds = %d after a new packet, want 0", idle)
	}

	// A failed connection is not running, before and after Stop.
	tun.fail()
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds after the connection closed = %d, want -1", idle)
	}
	engine.Stop()
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds after Stop = %d, want -1", idle)
	}
}
