package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"os"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// DESIGN19 PRIV-2, relay amnesia (operator option, off by default): with -peer-scrub the relay asks the root helper
// every scrubEvery to clear the kernel's latest-handshake time and transfer counters of every WireGuard peer that has
// no live session (store.PeerScrub). It positions nothing in the negotiation.

// scrubEvery is how often the relay asks; a peer's handshake time thus lasts at most about scrubAfter (5 min) plus
// this after its session ended.
var scrubEvery = time.Minute

func init() {
	registerRelayExtension(relayExtension{
		name: "scrub",
		register: func(flags *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := flags.Bool("peer-scrub", false, "with -https3, privacy: every minute, clear the WireGuard handshake time and "+
				"transfer counters of peers without a live session (through the enrollment helper)")
			// The pq extension (registered before this one, by name) defines the helper socket flag.
			socket := flags.Lookup("pq-psk-socket")
			return func(_ *cuventransport.Negotiation, https bool) error {
				if !*on {
					return nil
				}
				if !https {
					return errors.New("-peer-scrub requires -https3")
				}
				path := defaultEnrollSocket
				if socket != nil {
					path = socket.Value.String()
				}
				if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
					return errors.New("-peer-scrub needs the enrollment helper's socket " + path)
				}
				go scrubPeriodically(context.Background(), pqpsk.UnixHelper{Path: path, Timeout: 30 * time.Second}, scrubEvery)
				return nil
			}
		},
	})
}

// scrubPeriodically asks the helper every period until ctx ends; a failed request is retried at the next period.
func scrubPeriodically(ctx context.Context, h pqpsk.UnixHelper, period time.Duration) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		_ = h.PeerScrub(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
