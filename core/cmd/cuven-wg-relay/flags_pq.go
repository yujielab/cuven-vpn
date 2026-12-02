package main

import (
	"errors"
	"flag"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// WP-PQ's relay flags (DESIGN15 I12b, 实验性): -pq-psk-rotation serves the post-quantum pre-shared key rotation
// route through the root enrollment helper and grants pqr. Off by default.
func init() {
	registerRelayExtension(relayExtension{
		name: "pq",
		bits: []cuventransport.NegBit{cuventransport.NegPQR},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("pq-psk-rotation", false, "with -https3, experimental: rotate each device's WireGuard "+
				"pre-shared key with ML-KEM-768 when its client asks (后量子前向安全); needs the enrollment helper")
			socket := fs.String("pq-psk-socket", defaultEnrollSocket, "with -pq-psk-rotation, the socket of the root helper")
			return func(n *cuventransport.Negotiation, https bool) error {
				if !*on {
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
				n.Offer = n.Offer.With(cuventransport.NegPQR)
				n.Routes = append(n.Routes, func(ring *cuventransport.KeyRing, next cuventransport.RouteHandler) cuventransport.RouteHandler {
					return cuventransport.NewPQRoutes(ring, helper, next)
				})
				return nil
			}
		},
	})
}
