//go:build sim

package sim

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// TestStackBulk runs the real stack (wg.Tunnel, the HTTPS/3 relay, wireguard-go) in the bubble: a WireGuard
// handshake through the relay and a 4 MiB inner TCP download through a 20 Mbit/s, 40 ms path.
func TestStackBulk(t *testing.T) {
	done := make(chan string, 1)
	go func() {
		synctest.Test(t, func(t *testing.T) {
			imp := Impairment{RateBps: 20e6, Delay: 20 * time.Millisecond}
			path := NewPath(imp, imp, 1)
			start := time.Now()
			stack, err := StartStack(path, nil)
			if err != nil {
				t.Errorf("start: %v", err)
				_ = path.Endpoint(0).Close()
				_ = path.Endpoint(1).Close()
				done <- "start failed"
				return
			}
			opened := time.Since(start)
			ctx, cancel := context.WithCancel(context.Background())
			client, server := stack.Conns(ctx)
			r := TCPTransfer(client, server, TCPOptions{Bytes: 4 << 20, MSS: 1200, CC: Cubic, Deadline: 2 * time.Minute})
			cancel()
			stack.Close()
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
			synctest.Wait()
			t.Logf("opened in %v virtual; %d bytes in %v (%.2f Mbit/s), %d retransmits, partial %v",
				opened, r.Bytes, r.Duration, r.Goodput()/1e6, r.Retransmits, r.Partial)
			if r.Partial || r.Goodput() < 10e6 {
				t.Errorf("goodput %.2f Mbit/s", r.Goodput()/1e6)
			}
			done <- "ok"
		})
	}()
	select {
	case outcome := <-done:
		if outcome != "ok" {
			t.Fatal(outcome)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the stack did not finish within 60 s of real time: something in it blocks non-durably")
	}
}
