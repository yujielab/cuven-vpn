package quicpatch

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// delayConn delays every datagram the client writes by delay (a path with a
// stable RTT), and drops the dropAt-th full-size 1-RTT datagram (0: none).
type delayConn struct {
	net.PacketConn
	delay  time.Duration
	dropAt int64
	full   atomic.Int64
	wg     sync.WaitGroup
}

func (c *delayConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if b[0]&0x80 == 0 && len(b) >= 1200 && c.full.Add(1) == c.dropAt {
		return len(b), nil
	}
	p := append([]byte(nil), b...)
	c.wg.Add(1)
	time.AfterFunc(c.delay, func() {
		defer c.wg.Done()
		c.PacketConn.WriteTo(p, addr)
	})
	return len(b), nil
}

// A long delay keeps the RTT within careful resume's factor of two even on
// a loaded machine.
const pathDelay = 50 * time.Millisecond

// resumeRun sends size bytes over a 50 ms path and returns the largest
// congestion window seen while the data flowed, and the final one.
func resumeRun(t *testing.T, server net.Addr, conf *quic.Config, size int, dropAt int64) (peak, final uint64) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := &delayConn{PacketConn: udp, delay: pathDelay, dropAt: dropAt}
	tr := &quic.Transport{Conn: conn}
	t.Cleanup(func() { tr.Close(); conn.wg.Wait() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	qc, err := tr.Dial(ctx, server, clientTLS(), conf)
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")
	done := make(chan struct{})
	go func() {
		defer close(done)
		exchange(t, qc, size, 0, 0)
	}()
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return peak, qc.ConnectionStats().CongestionWindow
		case <-tick.C:
			peak = max(peak, qc.ConnectionStats().CongestionWindow)
		}
	}
}

func resumeWith(cwnd uint64, rtt time.Duration, ok bool) *quic.Config {
	return &quic.Config{CarefulResume: func() (uint64, time.Duration, bool) { return cwnd, rtt, ok }}
}

// TestCarefulResume checks patch 12 on a 20 ms path: with a previous
// window of 4 MiB and a matching RTT the window jumps to 2 MiB; with an RTT
// far off, or declined, it grows by slow start only.
func TestCarefulResume(t *testing.T) {
	server := echoServer(t, &quic.Config{})
	const previous = 4 << 20
	const size = 512 << 10
	base, _ := resumeRun(t, server, &quic.Config{}, size, 0)
	resumed, _ := resumeRun(t, server, resumeWith(previous, pathDelay, true), size, 0)
	far, _ := resumeRun(t, server, resumeWith(previous, 10*pathDelay, true), size, 0)
	off, _ := resumeRun(t, server, resumeWith(previous, pathDelay, false), size, 0)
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
// window falls to what was delivered since the jump, far below NewReno's own
// reaction (0.7 of the 2 MiB jump).
func TestCarefulResumeRetreats(t *testing.T) {
	server := echoServer(t, &quic.Config{})
	const previous = 4 << 20
	peak, final := resumeRun(t, server, resumeWith(previous, pathDelay, true), 1<<20, 60)
	if peak < previous/2 {
		t.Fatalf("no jump (peak %d)", peak)
	}
	if final >= previous/4 {
		t.Fatalf("window %d after a loss in the unvalidated flight", final)
	}
}
