//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// labTCPStripe applies a row's TCP carrier striping switches (R18 robustness, sub-track tcp-stripe) to the client
// engine: CUVEN_TCP_STRIPE=N (connections per TCP carrier session; the relay needs -tcp-stripe),
// CUVEN_TCP_STRIPE_ADAPTIVE=1 (further connections only while the kernel reports loss), CUVEN_TCP_STRIPE_HOLE_MS
// (the resequencer's hole timeout) and CUVEN_TCP_STRIPE_LOG=FILE (a line of counters every 5 s).
func labTCPStripe() {
	n, _ := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE"))
	if n < 2 {
		return
	}
	wg.SetTCPStripes(n)
	wg.SetTCPStripeAdaptive(os.Getenv("CUVEN_TCP_STRIPE_ADAPTIVE") == "1")
	if ms, err := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE_HOLE_MS")); err == nil && ms >= 0 {
		cuventransport.StripeHoleTimeout = time.Duration(ms) * time.Millisecond
	}
	if name := os.Getenv("CUVEN_TCP_STRIPE_LOG"); name != "" {
		go func() {
			for range time.Tick(5 * time.Second) {
				f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
				if err != nil {
					return
				}
				fmt.Fprintf(f, "%s %+v\n", time.Now().Format("15:04:05"), wg.ReadTCPStripeStats())
				f.Close()
			}
		}()
	}
}
