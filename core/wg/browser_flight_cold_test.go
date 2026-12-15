//go:build advlab

package wg

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// TestBrowserFlightColdConnect is the cold-connect cost of the stealth arms (a measurement: CUVEN_COLD_CONNECT=1 runs
// it): Open to the first echoed line of the first device TCP connection, at an 80 ms round trip through the test
// forwarder, n=CUVEN_COLD_CONNECT_N per arm (default 10), arms interleaved. Arms as TestSpeculativeOpeningTell's:
// off, template (CUVEN_BROWSER_OPENING), flight (template + CUVEN_BROWSER_FLIGHT + the relay's -browser-answer), and
// each with the speculative first flight (spec, template-spec, flight-spec). It reports the median in round trips.
func TestBrowserFlightColdConnect(t *testing.T) {
	if os.Getenv("CUVEN_COLD_CONNECT") == "" {
		t.Skip("CUVEN_COLD_CONNECT=1 runs the cold-connect measurement")
	}
	n := 10
	if v := os.Getenv("CUVEN_COLD_CONNECT_N"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	const oneWay = 40 * time.Millisecond
	arms := []string{"off", "template", "flight", "spec", "template-spec", "flight-spec"}
	took := map[string][]time.Duration{}
	for i := range n {
		for _, arm := range arms {
			flight := strings.HasPrefix(arm, "flight")
			env := specStartWith(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc),
				cuventransport.HTTPS3Options{BrowserAnswer: flight})
			env.quic.delay.Store(int64(oneWay))
			SetSpeculativeFirstFlight(strings.HasSuffix(arm, "spec"))
			SetBrowserOpening(strings.HasPrefix(arm, "template") || flight)
			SetBrowserFlight(flight)
			echo := specEchoServer(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			start := time.Now()
			tunnel := specOpen(t, ctx, env.cfg)
			device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
			conn := specEcho(t, ctx, device, echo)
			d := time.Since(start)
			_ = conn.Close()
			tunnel.Close()
			cancel()
			SetBrowserOpening(false)
			SetBrowserFlight(false)
			took[arm] = append(took[arm], d)
			_ = i
		}
	}
	rtt := 2 * oneWay
	for _, arm := range arms {
		ds := slices.Clone(took[arm])
		slices.Sort(ds)
		med := ds[len(ds)/2]
		t.Log(fmt.Sprintf("cold connect %-14s n=%d median %v (%.2f RTT) min %v max %v", arm, len(ds), med.Round(100*time.Microsecond),
			float64(med)/float64(rtt), ds[0].Round(100*time.Microsecond), ds[len(ds)-1].Round(100*time.Microsecond)))
	}
}
