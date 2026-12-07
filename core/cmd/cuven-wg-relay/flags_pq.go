package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log"
	"os"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// revertAtStartup is false in tests, which parse flags many times and run no helper.
var revertAtStartup = true

// WP-PQ's relay flags (DESIGN15 I12b, 实验性): -pq-psk-rotation serves the post-quantum pre-shared key rotation
// route through the root enrollment helper and grants pqr. Off by default.
func init() {
	registerRelayExtension(relayExtension{
		name: "pq",
		bits: []cuventransport.NegBit{cuventransport.NegPQR, cuventransport.NegPQI},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("pq-psk-rotation", false, "with -https3, experimental and expert-only: rotate each device's "+
				"WireGuard pre-shared key with ML-KEM-768 when its client asks (后量子前向安全); needs the enrollment "+
				"helper. It passed its D-25 gates in CI (formal model, fault injection), not yet in the field; installer --pq-psk")
			socket := fs.String("pq-psk-socket", defaultEnrollSocket, "with -pq-psk-rotation, the socket of the root helper")
			return func(n *cuventransport.Negotiation, https bool) error {
				if !*on {
					if https && revertAtStartup {
						// Keys rotated under an earlier configuration would lock their devices out: restore
						// the configured ones, best effort, without delaying startup.
						go revertAllAtStartup(pqpsk.UnixHelper{Path: *socket, Timeout: 30 * time.Second})
					}
					return nil
				}
				if !https {
					return errors.New("-pq-psk-rotation requires -https3")
				}
				// The "chain" extension applies before this one (registry order). A chain relay holds no
				// WireGuard peer, and it does not route rotations to the next relay yet.
				if n.Upstream != nil {
					return errors.New("-pq-psk-rotation belongs on the next relay; chain mode does not route rotations yet")
				}
				helper := pqpsk.UnixHelper{Path: *socket, Timeout: 8 * time.Second}
				// pqi (DESIGN19 PRIV-1): the same route on the carrier connection, padded.
				n.Offer = n.Offer.With(cuventransport.NegPQR).With(cuventransport.NegPQI)
				n.Routes = append(n.Routes, func(ring *cuventransport.KeyRing, next cuventransport.RouteHandler) cuventransport.RouteHandler {
					return cuventransport.NewPQRoutes(ring, helper, next)
				})
				return nil
			}
		},
	})
}

// The startup revert's retries: the helper refuses while an enrollment holds its lock, and with rotation off
// nothing else would restore a rotated key.
var (
	revertAllAttempts = 5
	revertAllBackoff  = 10 * time.Second
)

// revertAllAtStartup asks the helper to restore every peer's configured key, retrying. A relay without a helper
// socket (deployed without the installer) has nothing to restore and skips it quietly. Any other failure is logged
// once, with what the operator should do: the helper is this same binary (-enroll-helper, socket-activated per
// request), so a helper from before WP-PQ cannot answer, and an answer it cannot read is a fault, not old age.
func revertAllAtStartup(h pqpsk.UnixHelper) {
	if _, err := os.Stat(h.Path); errors.Is(err, fs.ErrNotExist) {
		return
	}
	var err error
	for attempt := range revertAllAttempts {
		if attempt > 0 {
			time.Sleep(revertAllBackoff)
		}
		if err = h.RevertAll(context.Background()); err == nil {
			return
		}
	}
	log.Printf("could not restore the configured WireGuard pre-shared keys: %v; if post-quantum rotation was ever on, "+
		"restart wg-quick to restore them", err)
}
