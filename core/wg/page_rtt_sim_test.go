//go:build sim

package wg

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// TestPageLoadRoundTrips is the matrix's page cell in process, as a bound instead of a figure: over an emulated
// 20 Mbit/s path at 80 and 300 ms RTT, a page is one document and then 49 objects at once, each on a new device
// connection (the matrix's PageSizes). In 标准 with TCP 加速 every connection is one CONNECT stream, so a page should
// cost two round trips (the document's, the burst's) plus the time the link needs for its bytes:
//
//   - the relay must have had at least 49 of the session's streams open at once (carrier_tcp_session_peak): with the
//     listener's 16 streams never raised (0.2.1, measured 2.83 s at 300 ms against TUIC's 1.56) the burst went out
//     in waves of 15, each wave two round trips behind the last;
//
//   - each page must end within 2 RTT + its bytes on the wire at the link rate + an allowance (pageSlack: one more
//     RTT and 15 % of the transfer, for the QUIC and stream framing and the controller's ramp after the idle gap).
//     A wave, or a stream window that holds a response to 64 KiB for a round trip, costs more than that.
//
//     cd core && go test -tags sim ./wg -run '^TestPageLoadRoundTrips$' -count=1 -v
func TestPageLoadRoundTrips(t *testing.T) {
	for _, rtt := range []time.Duration{80 * time.Millisecond, 300 * time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) { pageLoadRoundTrips(t, rtt) })
	}
}

func pageLoadRoundTrips(t *testing.T, rtt time.Duration) {
	const (
		mbit  = 20
		pages = 3
		hosts = 50
	)
	if os.Getenv("CUVEN_PAGE_NO_RAISE") == "1" { // the check's own check: 0.2.1's 16 streams must fail it
		was := cuventransport.TCPTermRaiseStreams.Load()
		cuventransport.TCPTermRaiseStreams.Store(0)
		t.Cleanup(func() { cuventransport.TCPTermRaiseStreams.Store(was) })
	}
	counters := &cuventransport.RelayCounters{}
	env := specStartWith(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc),
		cuventransport.HTTPS3Options{Counters: counters})
	env.quic.delay.Store(int64(rtt / 2))
	env.quic.rate.Store(mbit * 1_000_000)
	origin := sizedServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	tunnel := specOpen(t, ctx, env.cfg)
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	awaitCarrier(t, tunnel)
	fetch := func(size int) error {
		conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(origin))
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
		if _, err := fmt.Fprintf(conn, "%d\n", size); err != nil {
			return err
		}
		buf := make([]byte, 32<<10)
		for got := 0; got < size; {
			k, err := conn.Read(buf)
			if err != nil {
				return fmt.Errorf("%d of %d bytes: %w", got, size, err)
			}
			got += k
		}
		return nil
	}
	page := func(seed uint64) (time.Duration, int) {
		sizes := pageSizes(seed, hosts)
		total := 0
		for _, s := range sizes {
			total += s
		}
		start := time.Now()
		if err := fetch(sizes[0]); err != nil {
			t.Fatalf("page %d: document: %v", seed, err)
		}
		var objects sync.WaitGroup
		errs := make(chan error, hosts)
		for _, size := range sizes[1:] {
			objects.Go(func() { errs <- fetch(size) })
		}
		objects.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("page %d: %v", seed, err)
			}
		}
		return time.Since(start), total
	}
	page(1000) // the matrix's warm-up page: the tunnel's first flows, the controller's start
	for seed := uint64(1); seed <= pages; seed++ {
		time.Sleep(500 * time.Millisecond)
		took, bytes := page(seed)
		transfer := time.Duration(float64(bytes) * 8 / (mbit * 1e6) * float64(time.Second))
		floor := 2*rtt + transfer
		limit := floor + pageSlack(rtt, transfer)
		t.Logf("rtt %v page %d: %v for %d kB (2 RTT + transfer = %v, limit %v, %.2f RTT over the floor)", rtt, seed,
			took.Round(time.Millisecond), bytes/1000, floor.Round(time.Millisecond), limit.Round(time.Millisecond),
			float64(took-floor)/float64(rtt))
		if took > limit {
			t.Errorf("rtt %v page %d took %v, over 2 RTT + transfer + allowance = %v: %.2f round trips too many",
				rtt, seed, took.Round(time.Millisecond), limit.Round(time.Millisecond), float64(took-floor)/float64(rtt))
		}
	}
	if peak := counters.CarrierTCPSessionPeak.Load(); peak < hosts-1 {
		t.Errorf("rtt %v: the relay had at most %d of the session's streams open at once, want the page's %d", rtt, peak, hosts-1)
	}
}

// pageSlack is what a page may take beyond 2 RTT + its bytes at the link rate: one round trip and 15 % of the
// transfer.
func pageSlack(rtt, transfer time.Duration) time.Duration { return rtt + transfer*15/100 }
