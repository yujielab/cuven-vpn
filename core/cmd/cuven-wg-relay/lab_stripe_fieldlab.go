//go:build fieldlab

package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The field lab's tuning of TCP carrier striping on the relay (build tag fieldlab, never a release), the same
// variables its client reads (internal/fieldlab/speed/stripe_lab.go): CUVEN_TCP_STRIPE_HOLE_MS (the resequencer's
// hole timeout; negative: no resequencing) and CUVEN_TCP_STRIPE_BATCH (bytes a member's writer takes per write).
func init() {
	if ms, err := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE_HOLE_MS")); err == nil {
		cuventransport.StripeHoleTimeout = time.Duration(ms) * time.Millisecond
	}
	if b, err := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE_BATCH")); err == nil && b > 0 {
		cuventransport.StripeBatch = b
	}
	if b, err := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE_LOWAT")); err == nil && b > 0 {
		cuventransport.StripeLowat = b
	}
	if kb, err := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE_HOLD_KB")); err == nil && kb > 0 {
		cuventransport.StripeHoldBytes = kb << 10
	}
	if ms, err := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE_NACK_MS")); err == nil && ms > 0 {
		cuventransport.StripeNackDelay = time.Duration(ms) * time.Millisecond
	}
	if ms, err := strconv.Atoi(os.Getenv("CUVEN_TCP_STRIPE_CODEL_MS")); err == nil && ms > 0 {
		cuventransport.StripeCoDelTarget = time.Duration(ms) * time.Millisecond
	}
	if name := os.Getenv("CUVEN_TCP_STRIPE_LOG"); name != "" {
		go func() {
			c := &cuventransport.StripeRelayCounters
			for range time.Tick(5 * time.Second) {
				f, err := os.OpenFile(name+".relay", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
				if err != nil {
					return
				}
				members, overflow, codel, reseq, resent, nacks := cuventransport.StripeRelayLive()
				fmt.Fprintf(f, "%s sessions %d joins %d refused %d | live: members %d overflow %d codel %d held %d skipped %d late %d dups %d maxheld %d resent %d nacks %d\n",
					time.Now().Format("15:04:05"), c.Sessions.Load(), c.Joins.Load(), c.JoinsRefused.Load(), members, overflow, codel,
					reseq.Held, reseq.Skipped, reseq.Late, reseq.Duplicates, reseq.MaxHeldBytes, resent, nacks)
				f.Close()
			}
		}()
	}
}
