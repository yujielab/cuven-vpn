package quicpatch

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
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
func streamWaits(t *testing.T, server net.Addr, bbr bool) ([]time.Duration, quic.ConnectionStats) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	link := &bottleneckConn{PacketConn: udp, rate: 10e6 / 8, queueLimit: 30 * time.Millisecond, delay: 20 * time.Millisecond}
	tr := &quic.Transport{Conn: link}
	t.Cleanup(func() { tr.Close(); link.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true, DatagramCCBypass: true, CongestionControlBBR: bbr})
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
	return waits, conn.ConnectionStats()
}

// TestDatagramCCBypassStreamsFirst (patch 15, agile's 3a and 3b): with the
// bypass saturating a 10 Mbit/s uplink, the connection's own stream frames
// still get through: p50 within about one RTT, p99 ≤ 300 ms (before, the
// stream waited 300–400 ms on average and seconds at worst).
func TestDatagramCCBypassStreamsFirst(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	waits, stats := streamWaits(t, server, false)
	p50, p99 := waits[len(waits)/2], waits[len(waits)*99/100]
	t.Logf("stream round trips under a bypass flood: p50 %v, p99 %v, max %v (%d bypass packets, %d lost, %d trips)",
		p50, p99, waits[len(waits)-1], stats.BypassPackets, stats.BypassLost, stats.BreakerTrips)
	if p50 > 100*time.Millisecond || p99 > 300*time.Millisecond {
		t.Fatalf("stream round trips p50 %v, p99 %v under a bypass flood", p50, p99)
	}
	// The bypass kept flowing meanwhile (over 4 s at 2 Mbit/s or more), and the breaker stayed closed.
	if stats.BypassPackets < 1000 || stats.BreakerTrips != 0 {
		t.Fatalf("%d bypass packets, %d trips", stats.BypassPackets, stats.BreakerTrips)
	}
}

// dropConn drops a share of the short-header datagrams a client writes once
// armed: every nth, or all of them with n 1.
type dropConn struct {
	net.PacketConn
	n     int64
	armed atomic.Bool
	count atomic.Int64
}

func (c *dropConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.armed.Load() && b[0]&0x80 == 0 && c.count.Add(1)%c.n == 0 {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

// floodOver dials over a 20 ms path behind drop, waits for the handshake,
// arms drop and floods the bypass until ctx ends.
func floodOver(t *testing.T, ctx context.Context, server net.Addr, n int64) (*quic.Conn, *dropConn) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delay := &delayConn{PacketConn: udp, delay: 20 * time.Millisecond}
	drop := &dropConn{PacketConn: delay, n: n}
	tr := &quic.Transport{Conn: drop}
	t.Cleanup(func() { tr.Close(); delay.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true, DatagramCCBypass: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	// The handshake is confirmed (no exchange: the echo server serves one
	// stream, the caller's).
	time.Sleep(200 * time.Millisecond)
	drop.armed.Store(true)
	go func() {
		payload := make([]byte, 1100)
		for ctx.Err() == nil {
			if conn.SendDatagramBypass(payload) != nil {
				return
			}
		}
	}()
	return conn, drop
}

// TestDatagramCCBypassStopsWithoutFeedback (lead's review, RFC 8084): when
// every packet is lost nothing is ever declared lost, but after a PTO the
// bypass stops until an ACK arrives.
func TestDatagramCCBypassStopsWithoutFeedback(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn, _ := floodOver(t, ctx, server, 1)
	time.Sleep(time.Second) // several PTOs
	before := conn.ConnectionStats()
	time.Sleep(time.Second)
	after := conn.ConnectionStats()
	t.Logf("bypass packets %d, then %d more in 1 s of total loss (trips %d)", before.BypassPackets, after.BypassPackets-before.BypassPackets, after.BreakerTrips)
	if after.BypassPackets != before.BypassPackets && after.BreakerTrips == 0 {
		t.Fatalf("%d bypass packets in a second without feedback", after.BypassPackets-before.BypassPackets)
	}
}

// TestDatagramCCBypassStreamUnderLoss (lead's probe): 5 % loss, below the
// breaker's threshold, and a bypass flood: a 64-byte stream echo still
// completes promptly (it took over 4 s before).
func TestDatagramCCBypassStreamUnderLoss(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn, _ := floodOver(t, ctx, server, 20)
	stream, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // the flood fills the path
	var worst time.Duration
	buf := make([]byte, 64)
	for range 20 {
		start := time.Now()
		if _, err := stream.Write(buf); err != nil {
			t.Fatal(err)
		}
		_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(stream, buf); err != nil {
			t.Fatal(err)
		}
		worst = max(worst, time.Since(start))
		time.Sleep(20 * time.Millisecond)
	}
	s := conn.ConnectionStats()
	t.Logf("worst echo %v under 5 %% loss and a bypass flood (smoothed RTT %v, %d bypass packets, %d lost, %d trips, cwnd %d)",
		worst, s.SmoothedRTT, s.BypassPackets, s.BypassLost, s.BreakerTrips, s.CongestionWindow)
	// About 2 × PTO on a 20 ms RTT path, with margin for a loaded machine: 500 ms.
	if worst > 500*time.Millisecond {
		t.Fatalf("worst stream echo %v", worst)
	}
}

// TestDatagramCCBypassBBRBulk (review of 85c781b): under BBR, whose samples
// include the bypass, bypass bytes stay in the window check. A bulk stream
// and a paced 2 Mbit/s bypass over a 10 Mbit/s bottleneck then share the
// path: few bypass datagrams are lost (with the bypass excluded from BBR's
// window, 36–45 % were lost, and the breaker tripped in longer runs).
func TestDatagramCCBypassBBRBulk(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	// Excluded from BBR's window, 36–45 % were lost on every run; in it, a
	// few %. A heavily loaded machine degrades the emulated bottleneck, so
	// the bound holds if any of three runs meets it.
	for attempt := range 3 {
		lost, sent := bbrBulkRun(t, server)
		if sent >= 200 && lost*5 <= sent {
			return
		}
		t.Logf("attempt %d: %d of %d bypass packets lost", attempt+1, lost, sent)
	}
	t.Fatal("more than 20 % of the bypass lost beside a bulk stream under BBR, three times")
}

func bbrBulkRun(t *testing.T, server net.Addr) (lost, sent uint64) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	link := &bottleneckConn{PacketConn: udp, rate: 10e6 / 8, queueLimit: 30 * time.Millisecond, delay: 20 * time.Millisecond}
	tr := &quic.Transport{Conn: link}
	t.Cleanup(func() { tr.Close(); link.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true, DatagramCCBypass: true, CongestionControlBBR: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go func() { // the echo comes back; read it so the stream keeps flowing
		buf := make([]byte, 64<<10)
		for {
			if _, err := stream.Read(buf); err != nil {
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 16<<10)
		for ctx.Err() == nil {
			if _, err := stream.Write(buf); err != nil {
				return
			}
		}
	}()
	payload := make([]byte, 1100)
	for tick := time.NewTicker(4400 * time.Microsecond); ctx.Err() == nil; <-tick.C { // 2 Mbit/s
		_ = conn.SendDatagramBypass(payload)
	}
	s := conn.ConnectionStats()
	link.mu.Lock()
	dropped := link.dropped
	link.mu.Unlock()
	t.Logf("BBR, bulk stream and a 2 Mbit/s bypass: %d bypass packets, %d lost, %d trips, %d dropped at the bottleneck",
		s.BypassPackets, s.BypassLost, s.BreakerTrips, dropped)
	return s.BypassLost, s.BypassPackets
}

// TestDatagramCCBypassStreamsFirstBBR (review of 28283bf): under BBR the
// bypass stays in the window, which a flood fills; the starvation bound then
// pauses the bypass a PTO after the stream last had a packet, whatever PINGs
// left meanwhile, so the echo completes (it hit a 10 s deadline before).
func TestDatagramCCBypassStreamsFirstBBR(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	waits, stats := streamWaits(t, server, true)
	p50, p99 := waits[len(waits)/2], waits[len(waits)*99/100]
	t.Logf("BBR: stream round trips under a bypass flood: p50 %v, p99 %v, max %v (%d bypass packets, %d lost, %d trips)",
		p50, p99, waits[len(waits)-1], stats.BypassPackets, stats.BypassLost, stats.BreakerTrips)
	// A PTO (a few RTTs) plus the queue: about 300 ms at worst.
	if p99 > 500*time.Millisecond {
		t.Fatalf("stream round trips p50 %v, p99 %v under a bypass flood with BBR", p50, p99)
	}
}

// TestDatagramCCBypassBurstsNoTrip (review of 28283bf): bursts larger than
// the pacer's, once a second, all acknowledged, then idle, never trip the
// breaker (they did when an interval with no ACK in its last PTO counted as
// lossy).
func TestDatagramCCBypassBurstsNoTrip(t *testing.T) {
	interval := quic.BypassBreakerInterval
	quic.BypassBreakerInterval = 500 * time.Millisecond
	t.Cleanup(func() { quic.BypassBreakerInterval = interval })
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delay := &delayConn{PacketConn: udp, delay: 20 * time.Millisecond}
	tr := &quic.Transport{Conn: delay}
	t.Cleanup(func() { tr.Close(); delay.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true, DatagramCCBypass: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	time.Sleep(200 * time.Millisecond)
	payload := make([]byte, 1100)
	for range 8 {
		for range 40 {
			_ = conn.SendDatagramBypass(payload)
		}
		time.Sleep(500 * time.Millisecond)
	}
	s := conn.ConnectionStats()
	t.Logf("bursts: %d bypass packets, %d lost, %d trips", s.BypassPackets, s.BypassLost, s.BreakerTrips)
	if s.BreakerTrips != 0 {
		t.Fatalf("the breaker tripped on acknowledged bursts (%d bypass packets, %d lost)", s.BypassPackets, s.BypassLost)
	}
}

// TestDatagramCCBypassMigration (review of e14dbdb): a migration declares the
// old path's in-flight bypass packets lost; they say nothing about the new
// path, so the breaker's interval starts over and the bypass keeps going.
// With one-interval trips, counting them would trip the breaker.
// migrationTripWindow: TestDatagramCCBypassMigration looks for a trip caused by the switch this long after it, two
// breaker intervals plus margin.
const migrationTripWindow = 250 * time.Millisecond

func TestDatagramCCBypassMigration(t *testing.T) {
	if raceEnabled {
		// Under the race detector the flood never fills the window, so no
		// bypass packet is in flight at a switch and nothing is tested.
		t.Skip("needs a flood that fills the window; not under -race")
	}
	intervals, interval, off, window, loss := quic.BypassBreakerIntervals, quic.BypassBreakerInterval, quic.BypassBreakerOff, quic.BypassBreakerWindow, quic.BypassBreakerLoss
	// One-interval trips at 25 % loss over 100 ms intervals, the path's RTT:
	// a switch declares a whole interval's worth of bypass packets lost, far
	// above it, while the flood's ordinary loss stays below. A trip before a
	// switch only turns the bypass off briefly and never for good, so the
	// next attempt runs.
	quic.BypassBreakerIntervals, quic.BypassBreakerInterval, quic.BypassBreakerLoss = 1, 100*time.Millisecond, 0.25
	quic.BypassBreakerOff, quic.BypassBreakerWindow = 300*time.Millisecond, time.Nanosecond
	t.Cleanup(func() {
		quic.BypassBreakerIntervals, quic.BypassBreakerInterval, quic.BypassBreakerLoss = intervals, interval, loss
		quic.BypassBreakerOff, quic.BypassBreakerWindow = off, window
	})
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	newPath := func() (*quic.Transport, *delayConn) {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		delay := &delayConn{PacketConn: udp, delay: 50 * time.Millisecond}
		tr := &quic.Transport{Conn: delay}
		t.Cleanup(func() { tr.Close(); delay.Close() })
		return tr, delay
	}
	tr, _ := newPath()
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true, DatagramCCBypass: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	time.Sleep(time.Second) // the handshake is confirmed
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		// A flood: the window fills, so bypass packets leave.
		payload := make([]byte, 1100)
		for ctx.Err() == nil {
			if conn.SendDatagramBypass(payload) != nil {
				return
			}
		}
	}()
	time.Sleep(time.Second) // bypass packets in flight on the old path
	// A switch at a moment with nothing in flight proves nothing: migrate
	// again (up to five times) until one declares bypass packets lost.
	var before, after quic.ConnectionStats
	for attempt := range 5 {
		time.Sleep(400 * time.Millisecond) // any earlier trip has ended
		tr2, _ := newPath()
		path, err := conn.AddPath(tr2)
		if err != nil {
			t.Fatal(err)
		}
		probeCtx, probeCancel := context.WithTimeout(t.Context(), 5*time.Second)
		err = path.Probe(probeCtx)
		probeCancel()
		if err != nil {
			t.Fatal(err)
		}
		before = conn.ConnectionStats()
		if err := path.Switch(); err != nil {
			t.Fatal(err)
		}
		// The switch declares the old path's bypass packets lost at once: counted, they would be more than the
		// interval's sent packets (1.2–6× in 80 runs under load) and trip it when it closes, ≤ 100 ms later. The
		// trip check ends at 250 ms. The flood's own loss on the new path (pacing starts over at the 2 Mbit/s floor)
		// comes later, at 300–500 ms while the rate ramps up, at up to 42 % in an interval: a trip then says
		// nothing about the migration's accounting and made this test flaky (edge, PR #4).
		time.Sleep(migrationTripWindow)
		switched := conn.ConnectionStats()
		time.Sleep(time.Second - migrationTripWindow)
		after = conn.ConnectionStats()
		t.Logf("migration %d: bypass packets %d before the switch, %d after; lost %d, then %d; trips %d, %d by %v, %d after 1 s",
			attempt+1, before.BypassPackets, after.BypassPackets, before.BypassLost, after.BypassLost, before.BreakerTrips,
			switched.BreakerTrips, migrationTripWindow, after.BreakerTrips)
		if switched.BreakerTrips != before.BreakerTrips {
			t.Fatalf("the breaker tripped on the bypass packets the migration declared lost (%d trips)", switched.BreakerTrips-before.BreakerTrips)
		}
		if after.BypassLost-before.BypassLost >= 5 {
			break
		}
	}
	if after.BypassLost-before.BypassLost < 5 {
		t.Fatalf("only %d bypass packets declared lost at the migration: the test does not exercise it", after.BypassLost-before.BypassLost)
	}
	if after.BypassPackets-before.BypassPackets < 50 {
		t.Fatalf("%d bypass packets after the migration", after.BypassPackets-before.BypassPackets)
	}
}
