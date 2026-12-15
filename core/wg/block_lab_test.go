package wg

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestBlockLab emulates the "survives a QUIC block" cell with a time: a running tunnel on HTTPS/3 over an 80 ms path
// (40 ms each way on UDP and on TCP), an inner packet every 10 ms answered at once by the server's TUN; then every
// UDP datagram is dropped both ways. The figure is the time from the block to the first answer the client reads
// again (on the same relay's TCP carrier), with the product's health configuration.
//
//	cd core && CUVEN_PERF=1 CUVEN_PERF_RUNS=5 go test ./wg -run '^TestBlockLab$' -count=1 -v
func TestBlockLab(t *testing.T) {
	perfRequire(t)
	if os.Getenv("CUVEN_FAST_STALL") == "1" {
		EnableFastStall(true)
		t.Cleanup(func() { EnableFastStall(false) })
	}
	if os.Getenv("CUVEN_STALL_TCP_LEG") == "1" {
		EnableStallTCPLeg(true)
		t.Cleanup(func() { EnableStallTCPLeg(false) })
	}
	var figures []float64
	for run := range perfRuns() {
		t.Run(fmt.Sprintf("run%d", run+1), func(t *testing.T) {
			ms, carrier := blockRun(t, 40*time.Millisecond)
			t.Logf("run %d: %.0f ms, carrier %s", run+1, ms, carrier)
			figures = append(figures, ms)
		})
	}
	t.Logf("BLOCK quic: %s", outageSummary(figures))
}

func blockRun(t *testing.T, oneWay time.Duration) (float64, string) {
	// Each run is a fresh client process in the matrix: the speculative-TCP bound starts empty.
	specTCP.mu.Lock()
	specTCP.last = nil
	specTCP.mu.Unlock()
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
	// One port for both legs, as the relay has: a second forwarder (delay, block) in front of the first, and a
	// delaying TCP proxy in front of the relay's TCP listener.
	front, proxy := itestListenPair(t)
	udp := itestForward(t, front, env.endpoint)
	udp.delay.Store(int64(oneWay))
	startDelayTCP(t, proxy, env.endpoint.String(), oneWay)
	cfg := env.cfg
	cfg.Obfuscation = cover.Balanced
	cfg.Endpoint = proxy.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	client := itestOpen(t, ctx, cfg, defaultHealth)
	if c := client.Carrier(); c != "https3" {
		t.Fatalf("carrier %q before the block", c)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	go func() {
		for {
			select {
			case got := <-env.server.tun.egress:
				if len(got) == itestNumbered {
					seq := binary.BigEndian.Uint64(got[itestNumbered-8:])
					_ = env.server.tun.inject(itestNumberedPacket(itestServer, itestClient, seq))
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	var seq atomic.Uint64
	go func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			_ = client.WritePacket(itestNumberedPacket(itestClient, itestServer, seq.Add(1)))
			select {
			case <-tick.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	answers := make(chan uint64, 1024)
	go func() {
		for {
			got, err := client.ReadPacket(ctx)
			if err != nil {
				return
			}
			if len(got) == itestNumbered {
				answers <- binary.BigEndian.Uint64(got[itestNumbered-8:])
			}
		}
	}()
	time.Sleep(2 * time.Second)
	udp.blocked.Store(true)
	start := time.Now()
	// The timeline: when the carrier changed and when a migration was counted.
	go func() {
		last, mig := client.Carrier(), client.mgr.migrations.Load()
		for ctx.Err() == nil {
			time.Sleep(5 * time.Millisecond)
			if ctx.Err() != nil {
				return
			}
			if c := client.Carrier(); c != last {
				t.Logf("  +%v carrier %s", time.Since(start).Round(time.Millisecond), c)
				last = c
			}
			if n := client.mgr.migrations.Load(); n != mig {
				t.Logf("  +%v migration", time.Since(start).Round(time.Millisecond))
				mig = n
			}
		}
	}()
	first := seq.Load() + 1 // an answer to a packet sent after the block
	for {
		select {
		case s := <-answers:
			if s >= first {
				return float64(time.Since(start)) / float64(time.Millisecond), client.Carrier()
			}
		case <-ctx.Done():
			t.Fatal("no answer after the block")
		}
	}
}

// startDelayTCP forwards l's connections to target, holding every chunk oneWay in each direction (in order).
func startDelayTCP(t *testing.T, l net.Listener, target string, oneWay time.Duration) {
	t.Helper()
	t.Cleanup(func() { l.Close() })
	pipe := func(dst, src net.Conn) {
		type chunk struct {
			at time.Time
			b  []byte
		}
		q := make(chan chunk, 4096)
		go func() {
			defer dst.Close()
			for c := range q {
				time.Sleep(time.Until(c.at))
				if _, err := dst.Write(c.b); err != nil {
					return
				}
			}
		}()
		buf := make([]byte, 64<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				q <- chunk{time.Now().Add(oneWay), append([]byte(nil), buf[:n]...)}
			}
			if err != nil {
				close(q)
				if err != io.EOF {
					src.Close()
				}
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp4", target)
			if err != nil {
				c.Close()
				continue
			}
			go pipe(up, c)
			go pipe(c, up)
		}
	}()
}
