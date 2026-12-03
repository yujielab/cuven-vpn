package wg

import (
	"context"
	"runtime"
	"testing"
	"time"
)

// R4 probe: a relay (or an on-path RST on TCP) that kills every carrier right
// after it is installed. Count the reconnects in 3 s.
func TestR4ReconnectStorm(t *testing.T) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, env.cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	g0 := runtime.NumGoroutine()
	start := time.Now()
	var last *activeCarrier
	kills := 0
	for time.Since(start) < 3*time.Second {
		if cur := client.mgr.current.Load(); cur != nil && cur != last {
			last = cur
			_ = cur.conn.Close()
			kills++
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-client.Done():
		t.Logf("tunnel failed: %v", client.failed())
	default:
	}
	time.Sleep(2 * time.Second)
	runtime.GC()
	runtime.ReadMemStats(&m1)
	t.Logf("goroutines %d -> %d, heap %d KiB -> %d KiB", g0, runtime.NumGoroutine(), m0.HeapAlloc>>10, m1.HeapAlloc>>10)
	t.Logf("in 3 s: carriers killed %d, CarrierReconnects %d", kills, client.Counters().CarrierReconnects)
	if n := client.Counters().CarrierReconnects; n > 10 {
		t.Fatalf("reconnect storm: %d reconnects in 3 s", n)
	}
}
