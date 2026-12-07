package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 R17 (anti-classification, packet sizes): -fullpad pads the HTTPS/3 listener's near-full 1-RTT packets to
// the path's current maximum (cuventransport.FullPadPolicy), so full-size downstream tunnel packets sit in real H3's
// full-size class. On by default; -fullpad=false turns it off. It offers no NEG position: padding is inside QUIC's
// encryption and any client reads it.

// relayFullPad is the parsed -fullpad, which run reads for HTTPS3Options.NoFullPad.
var relayFullPad = true

func init() {
	registerRelayExtension(relayExtension{
		name: "fullpad",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("fullpad", true,
				"with -https3: pad near-full QUIC packets to the path's maximum packet size (DESIGN19 R17)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				relayFullPad = *on
				return nil
			}
		},
	})
}
