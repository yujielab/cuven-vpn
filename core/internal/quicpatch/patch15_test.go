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

// countConn counts the short-header bytes a client writes after start.
type countConn struct {
	net.PacketConn
	mu    sync.Mutex
	start time.Time
	until time.Time
	bytes int
}

func (c *countConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	if now := time.Now(); b[0]&0x80 == 0 && !c.start.IsZero() && now.After(c.start) && now.Before(c.until) {
		c.bytes += len(b)
	}
	c.mu.Unlock()
	return c.PacketConn.WriteTo(b, addr)
}

// bypassPath is the one-way delay of burstBytes' path: no ACK of the burst
// returns within bypassWindow.
const (
	bypassPath   = 200 * time.Millisecond
	bypassWindow = 150 * time.Millisecond
)

// burstBytes dials over a 200 ms path, lets the handshake settle, then
// queues far more datagrams than the congestion window holds and returns the
// short-header bytes the client wrote in the next 150 ms (before any ACK of
// the burst can return) and the connection's stats. quic-go's own pacer
// spreads the window over about an RTT, so the window fills well inside it.
func burstBytes(t *testing.T, server net.Addr, conf *quic.Config, bypass bool) (int, quic.ConnectionStats) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delay := &delayConn{PacketConn: udp, delay: bypassPath}
	counter := &countConn{PacketConn: delay}
	tr := &quic.Transport{Conn: counter}
	t.Cleanup(func() { tr.Close(); delay.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, server, clientTLS(), conf)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	exchange(t, conn, 1<<10, 0, 0)
	time.Sleep(3 * bypassPath) // handshake confirmed, nothing in flight
	counter.mu.Lock()
	counter.start = time.Now()
	counter.until = counter.start.Add(bypassWindow)
	counter.mu.Unlock()
	go func() {
		payload := make([]byte, 1100)
		for range 200 {
			var err error
			if bypass {
				err = conn.SendDatagramBypass(payload)
			} else {
				err = conn.SendDatagram(payload)
			}
			if err != nil {
				return
			}
		}
	}()
	time.Sleep(bypassWindow + 10*time.Millisecond)
	counter.mu.Lock()
	defer counter.mu.Unlock()
	return counter.bytes, conn.ConnectionStats()
}

// TestDatagramCCBypass (patch 15): with DatagramCCBypass, datagrams sent with
// SendDatagramBypass keep leaving, paced, after the congestion window is full;
// SendDatagram, or SendDatagramBypass without the option, stops at the window.
func TestDatagramCCBypass(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	on := &quic.Config{EnableDatagrams: true, DatagramCCBypass: true}
	off := &quic.Config{EnableDatagrams: true}
	plain, plainStats := burstBytes(t, server, on, false)
	optionOff, offStats := burstBytes(t, server, off, true)
	bypass, bypassStats := burstBytes(t, server, on, true)
	t.Logf("first 150 ms of the burst: SendDatagram %d B, bypass without the option %d B, bypass %d B (cwnd %d, %d bypass packets)",
		plain, optionOff, bypass, bypassStats.CongestionWindow, bypassStats.BypassPackets)
	if plainStats.BypassPackets != 0 || offStats.BypassPackets != 0 {
		t.Fatalf("bypass packets without SendDatagramBypass and the option: %d, %d", plainStats.BypassPackets, offStats.BypassPackets)
	}
	if bypassStats.BypassPackets == 0 {
		t.Fatal("no bypass packet while the congestion window was full")
	}
	// The 2 Mbit/s floor gives about 250 kB/s beyond the window: ask for a
	// third of what 100 ms of it would add.
	if bypass < max(plain, optionOff)+8000 {
		t.Fatalf("bypass sent %d B, the window alone %d B", bypass, max(plain, optionOff))
	}
}

// lossyConn drops every third short-header datagram the client writes once
// armed.
type lossyConn struct {
	net.PacketConn
	armed atomic.Bool
	n     atomic.Int64
}

func (c *lossyConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.armed.Load() && b[0]&0x80 == 0 && c.n.Add(1)%3 == 0 {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

// TestDatagramCCBypassBreaker: an unresponsive bypass flood over a path that
// loses a third of its packets trips the circuit breaker (shortened
// intervals), which turns the bypass off.
func TestDatagramCCBypassBreaker(t *testing.T) {
	interval, off := quic.BypassBreakerInterval, quic.BypassBreakerOff
	quic.BypassBreakerInterval, quic.BypassBreakerOff = 100*time.Millisecond, 10*time.Second
	t.Cleanup(func() { quic.BypassBreakerInterval, quic.BypassBreakerOff = interval, off })
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delay := &delayConn{PacketConn: udp, delay: 20 * time.Millisecond}
	lossy := &lossyConn{PacketConn: delay}
	tr := &quic.Transport{Conn: lossy}
	t.Cleanup(func() { tr.Close(); delay.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true, DatagramCCBypass: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	exchange(t, conn, 1<<10, 0, 0)
	lossy.armed.Store(true)
	payload := make([]byte, 1100)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && conn.ConnectionStats().BreakerTrips == 0 {
		for range 50 {
			_ = conn.SendDatagramBypass(payload)
		}
		time.Sleep(5 * time.Millisecond)
	}
	s := conn.ConnectionStats()
	t.Logf("bypass packets %d, lost %d, trips %d", s.BypassPackets, s.BypassLost, s.BreakerTrips)
	if s.BreakerTrips == 0 {
		t.Fatal("the breaker did not trip under a third of bypass packets lost")
	}
	// Off: no more bypass packets.
	before := conn.ConnectionStats().BypassPackets
	for range 200 {
		_ = conn.SendDatagramBypass(payload)
	}
	time.Sleep(200 * time.Millisecond)
	if after := conn.ConnectionStats().BypassPackets; after != before {
		t.Fatalf("%d bypass packets after the trip", after-before)
	}
}
