package quicpatch

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/quicvarint"
)

// delayConn delays every datagram the client writes by delay (a path with a
// stable RTT), in order, and drops the dropAt-th full-size 1-RTT datagram
// (0: none). One goroutine delivers, so a loaded machine never reorders
// datagrams (which loss detection would count as losses).
type delayConn struct {
	net.PacketConn
	delay  time.Duration
	dropAt int64
	// dropHandshake drops the first datagram that carries a Handshake
	// packet (the client's Finished).
	dropHandshake bool
	droppedHS     atomic.Bool
	full          atomic.Int64
	once          sync.Once
	mu            sync.Mutex // guards closed and sends on queue
	closed        bool
	queue         chan delayed
	wg            sync.WaitGroup
}

type delayed struct {
	at   time.Time
	data []byte
	addr net.Addr
}

func (c *delayConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if b[0]&0x80 == 0 && len(b) >= 1200 && c.full.Add(1) == c.dropAt {
		return len(b), nil
	}
	if c.dropHandshake && hasHandshakePacket(b) && c.droppedHS.CompareAndSwap(false, true) {
		return len(b), nil
	}
	c.once.Do(func() {
		c.queue = make(chan delayed, 4096)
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
	if !c.closed {
		c.queue <- delayed{at: time.Now().Add(c.delay), data: append([]byte(nil), b...), addr: addr}
	}
	return len(b), nil
}

// Close stops delivery after what is queued.
func (c *delayConn) Close() error {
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

// A long delay keeps the RTT within careful resume's factor of two even on
// a loaded machine.
const pathDelay = 50 * time.Millisecond

// cwndTrace records the largest congestion window the connection reports in
// its metrics events: every change, however brief, unlike polling.
type cwndTrace struct{ peak atomic.Int64 }

func (c *cwndTrace) AddProducer() qlogwriter.Recorder { return c }
func (c *cwndTrace) Close() error                     { return nil }
func (c *cwndTrace) RecordEvent(e qlogwriter.Event) {
	if m, ok := e.(qlog.MetricsUpdated); ok {
		for {
			old := c.peak.Load()
			if int64(m.CongestionWindow) <= old || c.peak.CompareAndSwap(old, int64(m.CongestionWindow)) {
				return
			}
		}
	}
}

// resumeRun sends size bytes over a 50 ms path and returns the largest
// congestion window the connection reported, the final one and the
// smoothed RTT measured.
func resumeRun(t *testing.T, server net.Addr, conf *quic.Config, size int, dropAt int64) (peak, final uint64, rtt time.Duration) {
	return resumeRunDropping(t, server, conf, size, dropAt, false)
}

// resumeRunDropping is resumeRun that can also drop the client's first
// datagram with a Handshake packet.
func resumeRunDropping(t *testing.T, server net.Addr, conf *quic.Config, size int, dropAt int64, dropHandshake bool) (peak, final uint64, rtt time.Duration) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := &delayConn{PacketConn: udp, delay: pathDelay, dropAt: dropAt, dropHandshake: dropHandshake}
	tr := &quic.Transport{Conn: conn}
	t.Cleanup(func() { tr.Close(); conn.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	trace := &cwndTrace{}
	conf = conf.Clone()
	conf.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
	qc, err := tr.Dial(ctx, server, clientTLS(), conf)
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")
	exchange(t, qc, size, 0, 0)
	stats := qc.ConnectionStats()
	return uint64(trace.peak.Load()), stats.CongestionWindow, stats.SmoothedRTT
}

func resumeWith(cwnd uint64, rtt time.Duration, ok bool) *quic.Config {
	return &quic.Config{CarefulResume: func() (uint64, time.Duration, bool) { return cwnd, rtt, ok }}
}

// resumeJumps runs a resumed connection (previous window, RTT just measured
// by a plain run of probeSize) up to three times and returns the first run
// whose peak window reached previous/2, or the last one. The jump depends on
// the smoothed RTT at the first ACK after confirmation staying within a
// factor of two of the saved one, which a loaded machine can break: the
// positive cases retry, measuring the base RTT right before each attempt; the
// negative ones never do.
func resumeJumps(t *testing.T, server net.Addr, previous uint64, probeSize, size int, dropAt int64) (peak, final uint64, rtt time.Duration) {
	t.Helper()
	for attempt := range 3 {
		_, _, rtt = resumeRun(t, server, &quic.Config{}, probeSize, 0)
		peak, final, _ = resumeRun(t, server, resumeWith(previous, rtt, true), size, dropAt)
		if peak >= previous/2 {
			return peak, final, rtt
		}
		t.Logf("attempt %d: no jump (peak %d, base RTT %v)", attempt+1, peak, rtt)
	}
	return peak, final, rtt
}

// TestCarefulResume checks patch 12 on a 50 ms path: with a previous
// window of 4 MiB and a matching RTT the window jumps to 2 MiB; with an RTT
// far off, or declined, it grows by slow start only.
func TestCarefulResume(t *testing.T) {
	server := echoServer(t, &quic.Config{})
	const previous = 4 << 20
	const size = 512 << 10
	// The saved RTT is the one a plain run just measured on this path: on a
	// loaded machine the path's RTT is more than its 50 ms delay.
	resumed, _, rtt := resumeJumps(t, server, previous, size, size, 0)
	base, _, _ := resumeRun(t, server, &quic.Config{}, size, 0)
	far, _, _ := resumeRun(t, server, resumeWith(previous, 10*rtt, true), size, 0)
	off, _, _ := resumeRun(t, server, resumeWith(previous, rtt, false), size, 0)
	if resumed < previous/2 {
		t.Fatalf("careful resume: peak window %d, want ≥ %d", resumed, previous/2)
	}
	for name, w := range map[string]uint64{"no resume": base, "far RTT": far, "declined": off} {
		if w >= previous/2 {
			t.Fatalf("%s: peak window %d", name, w)
		}
	}
}

// TestCarefulResumeRetreats loses a packet of the unvalidated flight: the
// window retreats to max(min(PipeSize, jump)/2, minimum), at most half the
// 2 MiB jump, far below NewReno's own reaction (0.7 of it).
func TestCarefulResumeRetreats(t *testing.T) {
	server := echoServer(t, &quic.Config{})
	const previous = 4 << 20
	peak, final, _ := resumeJumps(t, server, previous, 64<<10, 1<<20, 60)
	if peak < previous/2 {
		t.Fatalf("no jump (peak %d)", peak)
	}
	if final >= previous/4 {
		t.Fatalf("window %d after a loss in the unvalidated flight", final)
	}
}

// TestCarefulResumeNotAfterHandshakeLoss loses the client's Finished:
// congestion before the handshake is confirmed means the path is not the one
// measured, so the window never jumps. quic-go recovers a lost handshake
// packet with a PTO probe (no congestion event), which patch 12 counts as
// congestion while careful resume waits.
func TestCarefulResumeNotAfterHandshakeLoss(t *testing.T) {
	server := echoServer(t, &quic.Config{})
	const previous = 4 << 20
	// The same run without the loss jumps, so the loss is what decides.
	peak, _, rtt := resumeJumps(t, server, previous, 64<<10, 512<<10, 0)
	if peak < previous/2 {
		t.Fatalf("no jump without the loss (peak %d)", peak)
	}
	if peak, _, _ := resumeRunDropping(t, server, resumeWith(previous, rtt, true), 512<<10, 0, true); peak >= previous/2 {
		t.Fatalf("jumped to %d after the Finished was lost", peak)
	}
}

// hasHandshakePacket reports whether a datagram's coalesced long-header
// packets include a Handshake packet (QUIC v1).
func hasHandshakePacket(b []byte) bool {
	for len(b) > 6 && b[0]&0x80 != 0 {
		typ := b[0] >> 4 & 3
		if typ == 2 {
			return true
		}
		r := b[5:]
		for range 2 { // DCID, SCID
			if len(r) < 1 || len(r) < 1+int(r[0]) {
				return false
			}
			r = r[1+int(r[0]):]
		}
		if typ == 0 { // Initial: token
			n, m, err := quicvarint.Parse(r)
			if err != nil || uint64(len(r)-m) < n {
				return false
			}
			r = r[m+int(n):]
		}
		n, m, err := quicvarint.Parse(r)
		if err != nil || uint64(len(r)-m) < n {
			return false
		}
		b = r[m+int(n):]
	}
	return false
}
