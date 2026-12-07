package main

import (
	"flag"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
)

// DESIGN19 LOSSY-3/4: -policer-pacing (default off, parked: see police.SetEnabled) puts every HTTPS/3 session's downlink controller under the
// policer- and bufferbloat-aware guard (internal/cc/police): the relay-wide controller (-quic-cc) for sessions that
// asked for none, and the granted or TCP-TERM controller otherwise. It offers no NEG position and changes no wire.
func init() {
	registerRelayExtension(relayExtension{
		name: "police",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("policer-pacing", false,
				"with -https3, experimental: pace each session's downlink just under a detected token-bucket policer's rate and keep a standing queue short (DESIGN19 LOSSY-3/4)")
			return func(_ *cuventransport.Negotiation, https bool) error {
				police.SetEnabled(*on)
				if !*on || !https {
					cuventransport.GuardDefault = nil
					return nil
				}
				cuventransport.GuardDefault = func() congestion.Controller {
					if relayBBR(false) {
						return police.Wrap(congestion.BBRv1())
					}
					return police.Wrap(congestion.NewReno())
				}
				return nil
			}
		},
	})
}
