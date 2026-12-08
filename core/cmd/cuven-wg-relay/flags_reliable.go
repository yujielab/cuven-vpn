package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The relay flag of R18 reliable carriage (a PROPOSAL, 实验性, off by default; cuventransport/reliable_carriage.go):
// -reliable-carriage=on offers NEG rc and ord. A session that asks for rc gets its downlink as capsules on the request
// stream; one that asks for ord (with fec) gets LOSSY-1 with ordered release (cuventransport/fec_order.go). Both send
// under the loss-tolerant controller (-trm-cc). The relay still carries only WireGuard ciphertext, so the
// position may be asked in 高安全模式. "all" is the lab form: every HTTPS/3 session's downlink goes as capsules, asked
// or not (with -quic-cc bbr1 for the controller); never for production.
func init() {
	registerRelayExtension(relayExtension{
		name: "reliable",
		bits: []cuventransport.NegBit{cuventransport.NegRC, cuventransport.NegOrd},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			mode := fs.String("reliable-carriage", "off",
				"with -https3, experimental: off, on (offer NEG rc: a session that asks gets its downlink as capsules on the reliable request stream under the loss-tolerant controller) or all (lab: every session, unasked)")
			return func(n *cuventransport.Negotiation, https bool) error {
				if p := os.Getenv("CUVEN_R18_DEBUG"); p != "" { // a lab aid: one line per second per session
					cuventransport.SetLabReliableDebug(p)
				}
				if n, err := strconv.Atoi(os.Getenv("CUVEN_R18_MIN")); err == nil { // a lab switch
					cuventransport.SetReliableMin(n)
				}
				if n, err := strconv.Atoi(os.Getenv("CUVEN_R18_AQM")); err == nil { // a lab switch
					cuventransport.SetReliableAQMScale(n)
				}
				switch *mode {
				case "off", "":
					return nil
				case "on", "all":
					if !https {
						return errors.New("-reliable-carriage requires -https3")
					}
					n.Offer = n.Offer.With(cuventransport.NegRC).With(cuventransport.NegOrd)
					cuventransport.SetReliableCarriageAll(*mode == "all")
					return nil
				}
				return fmt.Errorf("-reliable-carriage: %q is not off, on or all", *mode)
			}
		},
	})
}
