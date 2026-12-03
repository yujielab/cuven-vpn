package tunneltest

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func heapLive() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc + m.StackInuse)
}

// TestPendingConnectMemory (D17-A2b, for the ledger): a connect waiting for its Hysteria 2 open holds no endpoint and
// no buffers, only the handler goroutine, the forwarder's request and the flow. 96 of them (the cap) are measured.
func TestPendingConnectMemory(t *testing.T) {
	const n = 96
	release := make(chan struct{})
	var pending atomic.Int32
	device := relayPipe(t, true, func(ctx context.Context, _ string) (net.Conn, error) {
		pending.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, context.Canceled
	})
	defer close(release)
	// The device's own dialing sockets are measured apart (deviceSide) and subtracted.
	before := heapLive()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for i := range n {
		go func() {
			conn, err := device.DialTCP(ctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 443))
			if err == nil {
				conn.Close()
			}
		}()
	}
	for pending.Load() < n && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	if pending.Load() != n {
		t.Fatalf("%d of %d connects pending", pending.Load(), n)
	}
	used := heapLive() - before
	device0 := deviceSide(t, n)
	tunnelShare := used - device0
	per := tunnelShare / n
	t.Logf("%d pending connects: %d KiB with the device side, %d KiB of it the device's own dials; the tunnel holds %.1f KiB per pending connect",
		n, used>>10, device0>>10, float64(tunnelShare)/n/1024)
	// An endpoint with its 64 KiB buffers would be far above this.
	if per > 16<<10 {
		t.Fatalf("a pending connect holds %d KiB in the tunnel", per>>10)
	}
}

// blackHole is a pipe that swallows every packet: a device dialing into it measures the device side alone.
type blackHole struct{}

func (blackHole) WritePacket([]byte) error { return nil }
func (blackHole) ReadPacket(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// deviceSide returns the live bytes of n dials pending on a device whose SYNs go nowhere.
func deviceSide(t *testing.T, n int) int64 {
	device := NewDevice(t, blackHole{}, deviceAddr)
	before := heapLive()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for i := range n {
		go func() {
			conn, err := device.DialTCP(ctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 443))
			if err == nil {
				conn.Close()
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	return heapLive() - before
}
