package wg

import (
	"context"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// delayProxy forwards UDP and TCP on one loopback port to target, adding oneWay in each direction, so a loopback
// relay sits 2·oneWay away.
type delayProxy struct {
	addr   string
	closed chan struct{}
	wg     sync.WaitGroup
}

func startDelayProxy(t *testing.T, target string, oneWay time.Duration) *delayProxy {
	t.Helper()
	udp, listener := itestListenPair(t)
	p := &delayProxy{addr: udp.LocalAddr().String(), closed: make(chan struct{})}
	targetUDP, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(p.closed); udp.Close(); listener.Close(); p.wg.Wait() })
	later := func(f func()) { time.AfterFunc(oneWay, f) }
	// UDP: one upstream socket per client address.
	var mu sync.Mutex
	upstreams := map[string]*net.UDPConn{}
	p.wg.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := slices.Clone(buf[:n])
			mu.Lock()
			up, ok := upstreams[from.String()]
			if !ok {
				up, err = net.DialUDP("udp", nil, targetUDP)
				if err != nil {
					mu.Unlock()
					continue
				}
				upstreams[from.String()] = up
				client := from
				p.wg.Go(func() {
					rb := make([]byte, 65536)
					for {
						n, err := up.Read(rb)
						if err != nil {
							return
						}
						back := slices.Clone(rb[:n])
						later(func() { _, _ = udp.WriteToUDP(back, client) })
					}
				})
				go func() { <-p.closed; up.Close() }()
			}
			mu.Unlock()
			later(func() { _, _ = up.Write(pkt) })
		}
	})
	// TCP: each direction through a queue that releases each chunk oneWay after it was read, in order.
	pipe := func(dst, src net.Conn) {
		type chunk struct {
			at   time.Time
			data []byte
		}
		queue := make(chan chunk, 4096)
		go func() {
			for c := range queue {
				time.Sleep(time.Until(c.at))
				if _, err := dst.Write(c.data); err != nil {
					return
				}
			}
			dst.Close()
		}()
		buf := make([]byte, 65536)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				queue <- chunk{time.Now().Add(oneWay), slices.Clone(buf[:n])}
			}
			if err != nil {
				close(queue)
				return
			}
		}
	}
	p.wg.Go(func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go pipe(up, c)
			go pipe(c, up)
			go func() { <-p.closed; c.Close(); up.Close() }()
		}
	})
	return p
}

// TestPerfCoalescingConnectTime measures REL-1a (DESIGN19 §5): the time from Open to a completed WireGuard handshake
// at an 80 ms round trip, with 握手合并 off and on (on: the relay was seen granting cw), on HTTPS/3 and the TCP
// carrier. Set CUVEN_PERF=1 to run it; it reports medians and asserts nothing about the gain.
func TestPerfCoalescingConnectTime(t *testing.T) {
	if os.Getenv("CUVEN_PERF") == "" {
		t.Skip("set CUVEN_PERF=1 to measure")
	}
	const oneWay, runs = 40 * time.Millisecond, 10
	t.Cleanup(func() { EnableCoalescing(false) })
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
			Offer: cuventransport.NegSetOf(cuventransport.NegCW)}}, cuventransport.HTTPS3Options{})
		proxy := startDelayProxy(t, env.cfg.Endpoint, oneWay)
		cfg := env.cfg
		cfg.Endpoint = proxy.addr
		cfg.Carriers = []Carrier{carrier}
		for _, on := range []bool{false, true} {
			EnableCoalescing(on)
			processGrants = &grantMemory{granted: map[string]struct{}{}}
			var times []time.Duration
			for i := range runs + 1 {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				start := time.Now()
				client, err := open(ctx, cfg, 1280, itestHealth())
				took := time.Since(start)
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				client.Close()
				if i > 0 { // The first open teaches the grant memory (on) and warms nothing else.
					times = append(times, took)
				}
			}
			slices.Sort(times)
			t.Logf("%v, coalescing %v, RTT %v: median %v, min %v, max %v (n=%d)", carrier, on, 2*oneWay,
				times[len(times)/2], times[0], times[len(times)-1], len(times))
		}
	}
	_ = io.EOF
}
