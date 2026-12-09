package wg

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// The early window, under -race: between Open's early return and the first carrier's install, the app's reads
// (the extension's status and stats), the TRM early-window switch and several of the device's first TCP connections
// all run at once with the background opening. Every flow must be served, at least one of them speculatively, the
// carrier installed with trm and spc, and the speculation gone once it is.
func TestSpeculativeEarlyWindowRace(t *testing.T) {
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
	echo := specEchoServer(t)
	early := tcpTermEarlyWindow.Load()
	t.Cleanup(func() { SetTCPTermEarlyWindow(early) })
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	opens := SpeculativeOpens()
	tunnel := specOpen(t, ctx, env.cfg)
	if tunnel.Carrier() != "" {
		t.Fatal("not an early return")
	}
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = tunnel.Carrier()
				_ = tunnel.RelayGranted()
				_ = tunnel.CarrierLimits()
				_, _, _, _, _ = tunnel.WireStats()
				_ = tunnel.DataReport()
				_ = tunnel.ThrottleView()
				_ = tunnel.FEC()
				_, _ = tunnel.InnerIdle()
				if i == 0 {
					SetTCPTermEarlyWindow(!tcpTermEarlyWindow.Load())
				}
				time.Sleep(time.Millisecond)
			}
		})
	}

	const flows = 8
	var served atomic.Int32
	errs := make(chan error, flows)
	var dialers sync.WaitGroup
	for i := range flows {
		dialers.Go(func() {
			conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
			if err != nil {
				errs <- fmt.Errorf("flow %d: dial: %w", i, err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			line := fmt.Sprintf("flow %d\n", i)
			if _, err := conn.Write([]byte(line)); err != nil {
				errs <- fmt.Errorf("flow %d: write: %w", i, err)
				return
			}
			if got, err := bufio.NewReader(conn).ReadString('\n'); err != nil || got != line {
				errs <- fmt.Errorf("flow %d: echo %q, %v", i, got, err)
				return
			}
			served.Add(1)
		})
	}
	dialers.Wait()
	close(stop)
	readers.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if served.Load() != flows {
		t.Fatalf("%d of %d flows served", served.Load(), flows)
	}
	if SpeculativeOpens() == opens {
		t.Fatal("no flow left in the early window (raise specDelay?)")
	}
	awaitCarrier(t, tunnel)
	if granted := tunnel.RelayGranted(); !granted.Has(cuventransport.NegTrm) || !granted.Has(cuventransport.NegSpc) {
		t.Fatalf("relay granted %v, want trm and spc", granted)
	}
	if tunnel.mgr.trm.speculating() != nil {
		t.Fatal("speculation outlived the install")
	}
	t.Logf("%d flows, %d speculative", flows, SpeculativeOpens()-opens)
}

// The early window with the app's lifecycle calls: a network change, sleep and wake, a connection check, a mode
// set and then Close, while the device's flows are being opened. Nothing may race, and Close must end the opening
// with no carrier installed afterwards.
func TestSpeculativeEarlyWindowLifecycleRace(t *testing.T) {
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
	echo := specEchoServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	tunnel := specOpen(t, ctx, env.cfg)
	if tunnel.Carrier() != "" {
		t.Fatal("not an early return")
	}
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	var work sync.WaitGroup
	for range 4 {
		work.Go(func() {
			dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
			defer dialCancel()
			if conn, err := device.DialTCP(dialCtx, netip.MustParseAddrPort(echo)); err == nil {
				_ = conn.Close()
			}
		})
	}
	work.Go(func() { tunnel.NetworkChanged(netpath.Hint{Available: true, Name: "en0", Type: netpath.InterfaceWiFi}) })
	work.Go(func() { tunnel.Sleep(); tunnel.Wake(true) })
	work.Go(func() { _ = tunnel.CheckConnection() })
	work.Go(func() { tunnel.SetMode(ModeStandard) })
	time.Sleep(specDelay / 2)
	_ = tunnel.Close()
	work.Wait()
	select {
	case <-tunnel.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done not closed after Close")
	}
	deadline := time.Now().Add(10 * time.Second)
	for !tunnel.mgr.trm.firstDone.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the opening kept running after Close")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tunnel.Carrier() != "" {
		t.Fatal("a carrier was installed on a closed tunnel")
	}
}

// Warm connect stays at one round trip (a capped cell: both sides already take 1 RTT): on a running tunnel, a new
// device TCP connection's first response byte comes one client-relay round trip after its first byte leaves (the
// SYN is answered at the device's side, the request rides the CONNECT stream's first flight), with the speculative
// first flight off and on. Here the round trip is the forwarder's 100 ms and the destination is on loopback.
func TestWarmConnectOneRTT(t *testing.T) {
	for _, speculative := range []bool{false, true} {
		t.Run(fmt.Sprintf("speculative=%v", speculative), func(t *testing.T) {
			env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
			SetSpeculativeFirstFlight(speculative)
			echo := specEchoServer(t)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			tunnel := specOpen(t, ctx, env.cfg)
			device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
			specEcho(t, ctx, device, echo) // the cold connect's flow
			awaitCarrier(t, tunnel)
			const rtt = 2 * specDelay
			var worst time.Duration
			for i := range 5 {
				start := time.Now()
				conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := conn.Write([]byte("warm\n")); err != nil {
					t.Fatal(err)
				}
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					t.Fatal(err)
				}
				took := time.Since(start)
				_ = conn.Close()
				worst = max(worst, took)
				t.Logf("warm connect %d: %v (%.2f RTT)", i, took, float64(took)/float64(rtt))
			}
			if worst > rtt*3/2 {
				t.Fatalf("a warm connect took %v, over 1.5 round trips of %v", worst, rtt)
			}
		})
	}
}
