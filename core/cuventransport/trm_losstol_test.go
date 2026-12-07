package cuventransport

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// newRandomLossProxy forwards UDP between one client and target, delaying each datagram by delay and dropping a
// fraction loss of them at random in both directions.
func newRandomLossProxy(t *testing.T, target *net.UDPAddr, delay time.Duration, loss *atomic.Uint64) *net.UDPAddr {
	t.Helper()
	front, back := localSocket(t), localSocket(t)
	t.Cleanup(func() { front.Close(); back.Close() })
	var client atomic.Pointer[net.UDPAddr]
	forward := func(from, to *net.UDPConn, upstream bool) {
		buf := make([]byte, 2048)
		for {
			n, addr, err := from.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if upstream {
				client.Store(addr)
			}
			if rand.Float64() < float64(loss.Load())/1e6 {
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			dst := target
			if !upstream {
				dst = client.Load()
			}
			if dst == nil {
				continue
			}
			time.AfterFunc(delay, func() { _, _ = to.WriteToUDP(pkt, dst) })
		}
	}
	go forward(front, back, true)
	go forward(back, front, false)
	return front.LocalAddr().(*net.UDPAddr)
}

// r17: trm sessions with the loss-tolerant downlink (-trm-cc losstol) come up and download through a lossy 80 ms
// path, session after session (shield's decision run saw tunnels not come up with losstol).
func TestTrmLossTolDownload(t *testing.T) {
	for _, arm := range []struct {
		name string
		on   bool
	}{{"bbr1", false}, {"losstol", true}} {
		t.Run(arm.name, func(t *testing.T) { trmDownloadRuns(t, arm.on, 0.03) })
	}
}

func trmDownloadRuns(t *testing.T, lossTol bool, lossRate float64) {
	saved := TrmLossTolerant
	TrmLossTolerant = func() bool { return lossTol }
	t.Cleanup(func() { TrmLossTolerant = saved })
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	source, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	go func() {
		for {
			c, err := source.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				chunk := make([]byte, 32<<10)
				for {
					if _, err := c.Write(chunk); err != nil {
						return
					}
				}
			}()
		}
	}()
	for i := range 4 { // the harness admits a few sessions per relay
		// A proxy per session (it follows one client), lossless until the session is up: the harness's handshake
		// timeouts are short.
		via := *f
		var loss atomic.Uint64
		via.addr = newRandomLossProxy(t, f.addr, 40*time.Millisecond, &loss)
		start := time.Now()
		client := newH3Client(t, via.mustDial(t))
		authorization, _ := trmSession(t, client, key, NegSetOf(NegTrm))
		down, status := connectTCP(t, client, source.Addr().String(), authorization)
		if status != http.StatusOK {
			t.Fatalf("session %d: CONNECT got %d", i, status)
		}
		up := time.Since(start)
		loss.Store(uint64(lossRate * 1e6))
		start = time.Now()
		done := make(chan int64, 1)
		go func() { n, _ := io.CopyN(io.Discard, down, 4<<20); done <- n }()
		select {
		case n := <-done:
			t.Logf("session %d: up in %v, then 4 MiB in %v (%.1f Mbit/s)", i, up.Round(time.Millisecond),
				time.Since(start).Round(time.Millisecond), float64(n)*8/time.Since(start).Seconds()/1e6)
		case <-time.After(30 * time.Second):
			t.Fatalf("session %d: download stalled (up in %v)", i, up)
		}
		down.Close()
	}
}
