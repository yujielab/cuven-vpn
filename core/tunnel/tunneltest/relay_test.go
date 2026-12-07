package tunneltest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel"
)

var deviceAddr = netip.MustParseAddr("198.18.0.1")

// relayPipe opens a Hysteria 2 packet pipeline whose proxied TCP opens go to open, dial-first or not.
func relayPipe(t *testing.T, dialFirst bool, open func(context.Context, string) (net.Conn, error)) *Device {
	t.Helper()
	pipe, err := tunnel.OpenRelay(t.Context(), tunnel.Relay{
		OpenTCP: open,
		OpenUDP: func() (tunnel.UDPSession, error) { return nil, errors.New("no UDP here") },
	}, tunnel.Options{DialFirst: dialFirst})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
	return NewDevice(t, pipe, deviceAddr)
}

// echoOrigin answers each proxied open with one end of a pipe whose other end echoes.
func echoOrigin() net.Conn {
	device, origin := net.Pipe()
	go func() {
		defer origin.Close()
		_, _ = io.Copy(origin, origin)
	}()
	return device
}

// TestClosedPortResets (D17-A2b): with DialFirst, when the Hysteria 2 open fails the device's connect() fails with a
// reset before any handshake, as a closed port does through NAT. Off (the default), connect() succeeds and the flow
// is reset after, as before.
func TestClosedPortResets(t *testing.T) {
	for _, dialFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("dialFirst=%v", dialFirst), func(t *testing.T) {
			var opens atomic.Int32
			device := relayPipe(t, dialFirst, func(context.Context, string) (net.Conn, error) {
				opens.Add(1)
				time.Sleep(50 * time.Millisecond)
				return nil, syscall.ECONNREFUSED // the relay's status byte: failure
			})
			for _, port := range []uint16{1, 443, 8080} {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				conn, err := device.DialTCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), port))
				cancel()
				if !dialFirst {
					// Accepted at once, then reset when the open fails.
					if err != nil {
						t.Fatalf("port %d: connect() failed with dial-first off: %v", port, err)
					}
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("port %d: no reset after the failed open: %v", port, err)
					}
					conn.Close()
					continue
				}
				if err == nil {
					conn.Close()
					t.Fatalf("port %d: connect() succeeded although the origin refused", port)
				}
				if errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("port %d: connect() timed out instead of being reset: %v", port, err)
				}
			}
			if opens.Load() != 3 {
				t.Fatalf("%d opens for three connects", opens.Load())
			}
		})
	}
}

// TestConnectWaitsForOrigin (D17-A2b): connect() completes only once the Hysteria 2 open has succeeded, and the flow
// then carries data as before.
func TestConnectWaitsForOrigin(t *testing.T) {
	release := make(chan struct{})
	device := relayPipe(t, true, func(ctx context.Context, _ string) (net.Conn, error) {
		select {
		case <-release:
			return echoOrigin(), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	to := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.11"), 443)
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	conn, err := device.DialTCP(ctx, to)
	cancel()
	if err == nil {
		conn.Close()
		t.Fatal("connect() completed before the origin answered")
	}
	done := make(chan struct{})
	var dialErr error
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, dialErr = device.DialTCP(ctx, to)
	}()
	time.Sleep(100 * time.Millisecond)
	close(release)
	<-done
	if dialErr != nil {
		t.Fatalf("connect() after the origin answered: %v", dialErr)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo %q %v", got, err)
	}
}

// TestPageLoadUnderForwarderCap (D17-A2b's harness cell): with dial-first a pending connect holds a forwarder slot
// for a tunnel RTT plus the origin's. Page loads at 300 ms RTT open their hosts' connections in bursts; a SYN past
// the forwarder cap is dropped and costs the device a 1 s SYN retransmit. So every connect of the burst must complete
// in one open time (well under 1 s), and the time to first byte must stay that of the open. The cell runs with and
// without dial-first: even without it, gVisor holds the slot through the handshake, and the old cap of 32 lost SYNs
// in a burst of 50.
func TestPageLoadUnderForwarderCap(t *testing.T) {
	const openTime = 320 * time.Millisecond // 300 ms tunnel RTT + 20 ms to the origin
	for _, dialFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("dialFirst=%v", dialFirst), func(t *testing.T) { pageLoads(t, dialFirst, openTime) })
	}
}

func pageLoads(t *testing.T, dialFirst bool, openTime time.Duration) {
	var pending, peak atomic.Int32
	device := relayPipe(t, dialFirst, func(ctx context.Context, _ string) (net.Conn, error) {
		n := pending.Add(1)
		defer pending.Add(-1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		select {
		case <-time.After(openTime):
			return echoOrigin(), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	// Hosts whose connections a page opens at once: a typical page's and a heavy page's third-party burst (each host
	// one HTTP/2 connection), and a heavy page with a second tab loading.
	for _, hosts := range []int{20, 50, 80} {
		t.Run(fmt.Sprintf("%d hosts", hosts), func(t *testing.T) {
			peak.Store(0)
			var wg sync.WaitGroup
			slow := make(chan string, hosts)
			for i := range hosts {
				wg.Go(func() {
					to := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(20 + i)}), 443)
					start := time.Now()
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					conn, err := device.DialTCP(ctx, to)
					if err != nil {
						slow <- fmt.Sprintf("%s: %v", to, err)
						return
					}
					defer conn.Close()
					connected := time.Since(start)
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := conn.Write([]byte("GET")); err != nil {
						slow <- fmt.Sprintf("%s: %v", to, err)
						return
					}
					b := make([]byte, 3)
					_, err = io.ReadFull(conn, b)
					firstByte := time.Since(start)
					if err != nil || connected > openTime+500*time.Millisecond || firstByte > openTime+600*time.Millisecond {
						slow <- fmt.Sprintf("%s: connected in %v, first byte in %v (%v)", to, connected, firstByte, err)
					}
				})
			}
			wg.Wait()
			close(slow)
			for s := range slow {
				t.Error(s)
			}
			t.Logf("%d hosts: at most %d opens pending at once", hosts, peak.Load())
		})
	}
}

// TestConnectAcceptedAtOnceWithoutDialFirst: with DialFirst off (the default), forwardTCP behaves as before
// D17-A2b: connect() completes before the open, and the flow carries data once it succeeds.
func TestConnectAcceptedAtOnceWithoutDialFirst(t *testing.T) {
	release := make(chan struct{})
	device := relayPipe(t, false, func(ctx context.Context, _ string) (net.Conn, error) {
		select {
		case <-release:
			return echoOrigin(), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := device.DialTCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.12"), 443))
	if err != nil {
		t.Fatalf("connect() with dial-first off waited for the open: %v", err)
	}
	defer conn.Close()
	close(release)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo %q %v", got, err)
	}
}

// TestFallbackOpenSendsNoReset (TCP-TERM): with DialFirst, an open that fails with tunnel.ErrFallback drops the SYN
// without a reset (the caller sends the connection another way), so connect() is not refused; the open sees the
// device's source address (tunnel.FlowSource).
func TestFallbackOpenSendsNoReset(t *testing.T) {
	sources := make(chan netip.AddrPort, 8)
	device := relayPipe(t, true, func(ctx context.Context, _ string) (net.Conn, error) {
		if source, ok := tunnel.FlowSource(ctx); ok {
			sources <- source
		}
		return nil, fmt.Errorf("refused for now: %w", tunnel.ErrFallback)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	conn, err := device.DialTCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.13"), 443))
	if err == nil {
		conn.Close()
		t.Fatal("connect() succeeded")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("connect() failed with %v, want a timeout (no reset)", err)
	}
	select {
	case source := <-sources:
		if !source.Addr().IsValid() || source.Port() == 0 {
			t.Fatalf("FlowSource %v", source)
		}
	default:
		t.Fatal("the open saw no FlowSource")
	}
}
