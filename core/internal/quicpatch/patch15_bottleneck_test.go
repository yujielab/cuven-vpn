package quicpatch

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// bottleneckConn is a client uplink with a rate limit, a drop-tail queue of
// at most queueLimit, and a fixed delay, delivering in order from one
// goroutine.
type bottleneckConn struct {
	net.PacketConn
	rate       float64 // bytes per second
	queueLimit time.Duration
	delay      time.Duration

	mu         sync.Mutex
	lastDepart time.Time
	queue      chan delayed
	closed     bool
	once       sync.Once
	wg         sync.WaitGroup
	dropped    int
}

func (c *bottleneckConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.once.Do(func() {
		c.queue = make(chan delayed, 1<<14)
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			for d := range c.queue {
				time.Sleep(time.Until(d.at))
				c.PacketConn.WriteTo(d.data, d.addr)
			}
		}()
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return len(b), nil
	}
	now := time.Now()
	start := now
	if c.lastDepart.After(now) {
		start = c.lastDepart
	}
	if start.Sub(now) > c.queueLimit {
		c.dropped++
		return len(b), nil
	}
	c.lastDepart = start.Add(time.Duration(float64(len(b)) / c.rate * float64(time.Second)))
	c.queue <- delayed{at: c.lastDepart.Add(c.delay), data: append([]byte(nil), b...), addr: addr}
	return len(b), nil
}

func (c *bottleneckConn) Close() error {
	c.once.Do(func() {})
	c.mu.Lock()
	if !c.closed && c.queue != nil {
		close(c.queue)
	}
	c.closed = true
	c.mu.Unlock()
	c.wg.Wait()
	return c.PacketConn.Close()
}

// streamWaits floods the bypass with 1100-byte datagrams over a 10 Mbit/s
// uplink (30 ms drop-tail queue, 20 ms delay) while a stream pings 64 bytes
// back and forth, and returns the stream round trips, sorted.
func streamWaits(t *testing.T, server net.Addr) []time.Duration {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	link := &bottleneckConn{PacketConn: udp, rate: 10e6 / 8, queueLimit: 30 * time.Millisecond, delay: 20 * time.Millisecond}
	tr := &quic.Transport{Conn: link}
	t.Cleanup(func() { tr.Close(); link.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true, DatagramCCBypass: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		payload := make([]byte, 1100)
		for ctx.Err() == nil {
			if conn.SendDatagramBypass(payload) != nil {
				return
			}
		}
	}()
	time.Sleep(time.Second) // the flood saturates the uplink
	var waits []time.Duration
	buf := make([]byte, 64)
	for range 60 {
		start := time.Now()
		if _, err := stream.Write(buf); err != nil {
			t.Fatal(err)
		}
		_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(stream, buf); err != nil {
			t.Fatal(err)
		}
		waits = append(waits, time.Since(start))
		time.Sleep(20 * time.Millisecond)
	}
	slices.Sort(waits)
	return waits
}

// TestDatagramCCBypassStreamsFirst (patch 15, agile's 3a and 3b): with the
// bypass saturating a 10 Mbit/s uplink, the connection's own stream frames
// still get through: p50 within about one RTT, p99 ≤ 300 ms (before, the
// stream waited 300–400 ms on average and seconds at worst).
func TestDatagramCCBypassStreamsFirst(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	waits := streamWaits(t, server)
	p50, p99 := waits[len(waits)/2], waits[len(waits)*99/100]
	t.Logf("stream round trips under a bypass flood: p50 %v, p99 %v, max %v", p50, p99, waits[len(waits)-1])
	if p50 > 100*time.Millisecond || p99 > 300*time.Millisecond {
		t.Fatalf("stream round trips p50 %v, p99 %v under a bypass flood", p50, p99)
	}
}
