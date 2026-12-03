package cuventransport

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// coverFakeOutput records what the relay half of obfuscation sends.
type coverFakeOutput struct {
	mu      sync.Mutex
	data    [][]byte
	covers  []int // dataLen of each cover envelope.
	maxData int
	isBusy  bool
}

func (o *coverFakeOutput) sendData(payload []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.data = append(o.data, bytes.Clone(payload))
	return nil
}

func (o *coverFakeOutput) sendCover(body []byte, dataLen int) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(body) != 1 || body[0] != 0 {
		panic("relay cover carries a request")
	}
	o.covers = append(o.covers, dataLen)
	return true
}

func (o *coverFakeOutput) maxDataLen() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.maxData
}

func (o *coverFakeOutput) busy() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.isBusy
}

// coverClock is a fake clock.
type coverClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *coverClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *coverClock) advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

// coverTestRelay returns a relayCover driven by a fake clock and a seeded
// random source, marked as running so the test calls step itself.
func coverTestRelay(t *testing.T, level cover.Level, out *coverFakeOutput, limiter *coverLimiter) (*relayCover, *coverClock) {
	t.Helper()
	c := newRelayCover(level, out, limiter)
	if c == nil {
		t.Fatal("no relay cover")
	}
	clock := &coverClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	c.now = clock.Now
	c.setRand(cover.SeededRand(uint64(level)))
	c.running.Store(true)
	return c, clock
}

// coverData is a WireGuard transport data message with content.
func coverData(value byte) []byte {
	data := bytes.Repeat([]byte{value}, 100)
	copy(data, []byte{4, 0, 0, 0})
	return data
}

func coverKeepalive(counter byte) []byte {
	k := transportData(7, uint64(counter))
	return k[:32]
}

func TestRelayCoverOffIsNil(t *testing.T) {
	out := &coverFakeOutput{maxData: 1405}
	c := newRelayCover(cover.Off, out, newCoverLimiter(0))
	if c != nil {
		t.Fatal("level 0 has relay cover")
	}
	// A nil relayCover changes nothing.
	c.request(cover.Request{Count: 10, Window: time.Second}.Body())
	if c.downstream(coverKeepalive(1)) {
		t.Fatal("nil relay cover took a packet")
	}
	c.run(context.Background())
	if newRelayCover(cover.Level(3), out, nil) != nil {
		t.Fatal("invalid level has relay cover")
	}
}

func TestRelayCoverTruncatesRequests(t *testing.T) {
	for _, level := range []cover.Level{cover.Balanced, cover.Strong} {
		out := &coverFakeOutput{maxData: 1405}
		c, clock := coverTestRelay(t, level, out, nil)
		p := cover.Relay(level)
		start := clock.Now()
		c.request(cover.Request{Count: 2000, Window: 20 * time.Second, Delay: 10 * time.Second, Mix: cover.MixLarge}.Body())
		if n := c.schedule.Len(); n > p.MaxCount || n < p.MaxCount-5 {
			t.Fatalf("level %d scheduled %d of a 2000 request, cap %d", level, n, p.MaxCount)
		}
		// Window and delay are capped: every event lies within delay +
		// 4 × window of the caps.
		latest := start.Add(p.MaxDelay + 4*p.MaxWindow)
		first, _ := c.schedule.Next()
		if first.Before(start.Add(p.MaxDelay)) {
			t.Fatalf("event before the capped delay: %v", first.Sub(start))
		}
		for range 3 {
			c.request(cover.Request{Count: 2000, Window: time.Second}.Body())
		}
		if n := c.schedule.Len(); n > p.MaxOutstanding {
			t.Fatalf("level %d holds %d events, cap %d", level, n, p.MaxOutstanding)
		}
		// Invalid requests are ignored as a whole.
		before := c.schedule.Len()
		bad := cover.Request{Count: 10, Window: time.Second}.Body()
		bad[7] = 9
		c.request(bad)
		c.request([]byte{0})
		c.request(bad[:5])
		if c.schedule.Len() != before {
			t.Fatal("invalid request scheduled cover")
		}
		// Drain: every cover goes out by the latest time, within the
		// per-session caps.
		for now := start; c.schedule.Len() > 0; now = clock.advance(time.Millisecond) {
			c.step(now)
			if now.After(latest.Add(time.Second)) {
				t.Fatalf("level %d: %d events left after the window", level, c.schedule.Len())
			}
		}
		if len(out.covers) == 0 || len(out.covers) > before {
			t.Fatalf("level %d sent %d covers of %d", level, len(out.covers), before)
		}
	}
}

func TestRelayCoverDelaysKeepalivesInOrder(t *testing.T) {
	out := &coverFakeOutput{maxData: 1405}
	c, clock := coverTestRelay(t, cover.Balanced, out, nil)
	arrival := map[byte]time.Time{}
	for i := range byte(10) {
		now := clock.advance(100 * time.Millisecond)
		arrival[i] = now
		if !c.downstream(coverKeepalive(i)) {
			t.Fatal("keepalive not taken over")
		}
	}
	// Data is sent by the caller at level 1.
	if c.downstream(coverData(1)) {
		t.Fatal("level 1 took over data")
	}
	for range 4000 {
		now := clock.advance(time.Millisecond)
		out.mu.Lock()
		before := len(out.data)
		out.mu.Unlock()
		c.step(now)
		out.mu.Lock()
		for i := before; i < len(out.data); i++ {
			if counter := out.data[i][8]; now.Sub(arrival[counter]) > 2500*time.Millisecond {
				t.Fatalf("keepalive %d delayed %v", counter, now.Sub(arrival[counter]))
			}
		}
		out.mu.Unlock()
	}
	if len(out.data) != 10 {
		t.Fatalf("%d keepalives sent", len(out.data))
	}
	for i, k := range out.data {
		if int(k[8]) != i || !bytes.Equal(k, coverKeepalive(byte(i))) {
			t.Fatalf("keepalive order %d: %x", i, k)
		}
	}
}

func TestRelayCoverStrongDelaysEveryPacket(t *testing.T) {
	out := &coverFakeOutput{maxData: 1405}
	c, clock := coverTestRelay(t, cover.Strong, out, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.running.Store(false)
	c.now = time.Now
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.run(ctx)
	}()
	for !c.running.Load() {
		time.Sleep(time.Millisecond)
	}
	_ = clock
	for i := range byte(50) {
		packet := coverData(i)
		if !c.downstream(packet) {
			t.Fatal("level 2 did not take over data")
		}
		packet[0] = 0xff // Copied, not retained.
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		out.mu.Lock()
		n := len(out.data)
		out.mu.Unlock()
		if n == 50 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of 50 packets released", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	out.mu.Lock()
	defer out.mu.Unlock()
	for i, packet := range out.data {
		if !bytes.Equal(packet, coverData(byte(i))) {
			t.Fatalf("packet %d out of order or modified", i)
		}
	}
	if c.downstream(coverData(1)) {
		t.Fatal("stopped relay cover took a packet")
	}
}

func TestRelayCoverSkipsWhileBusy(t *testing.T) {
	out := &coverFakeOutput{maxData: 1405, isBusy: true}
	c, clock := coverTestRelay(t, cover.Balanced, out, nil)
	c.request(cover.Request{Count: 50, Window: 100 * time.Millisecond}.Body())
	for range 1000 {
		c.step(clock.advance(time.Millisecond))
	}
	if len(out.covers) != 0 || c.schedule.Len() != 0 {
		t.Fatalf("busy session sent %d covers, %d left", len(out.covers), c.schedule.Len())
	}
}

func TestCoverLimiterBoundsBytesPerSecond(t *testing.T) {
	const rate = 100_000
	l := newCoverLimiter(rate)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	total := 0
	for i := range 10_000 {
		at := now.Add(time.Duration(i) * time.Millisecond) // 10 s.
		for l.allow(at, 1452) {
			total += 1452
		}
	}
	// At most one second's burst plus ten seconds at the rate.
	if limit := rate + 10*rate; total > limit || total < 10*rate-1452 {
		t.Fatalf("limiter allowed %d bytes in 10 s at %d/s", total, rate)
	}
	if newCoverLimiter(0).bucket.Rate != defaultCoverBytesPerSecond {
		t.Fatal("default limit")
	}
	var nilLimiter *coverLimiter
	if !nilLimiter.allow(now, 1<<20) {
		t.Fatal("nil limiter refused")
	}

	// Sessions share it.
	shared := newCoverLimiter(10_000)
	var sent int
	for _, level := range []cover.Level{cover.Balanced, cover.Strong} {
		out := &coverFakeOutput{maxData: 1405}
		c, clock := coverTestRelay(t, level, out, shared)
		c.now = func() time.Time { return now }
		c.request(cover.Request{Count: 300, Window: 50 * time.Millisecond, Mix: cover.MixLarge}.Body())
		for range 500 {
			c.step(clock.advance(time.Millisecond))
		}
		for _, dataLen := range out.covers {
			sent += estimateWire(dataLen)
		}
	}
	if sent > 2*10_000 {
		t.Fatalf("sessions sent %d bytes through a 10 kB/s limiter", sent)
	}
}
