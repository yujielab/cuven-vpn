package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// Offer reliable download (NEG rc, 高安全) and gated reliable carriage (NEG rcg, 智能: gated_carriage.go) on HTTPS/3.
// The installer inherits this default with -https3.
// Preserve the explicit "on" and "all" modes for lab runs with ordered repair (NEG ord, still experimental).
func init() {
	registerRelayExtension(relayExtension{
		name: "reliable",
		bits: []cuventransport.NegBit{cuventransport.NegRC, cuventransport.NegOrd, cuventransport.NegRCG},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			mode := fs.String("reliable-carriage", "auto",
				"auto (with -https3, offer reliable download on the request stream under BBRv1 to clients asking for rc, "+
					"and gated reliable carriage to clients asking for rcg: the stream only while the download is lossy and its sender backlogged), "+
					"off, on (also offer experimental ordered repair) or all (lab: force reliable download for every session)")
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
				case "auto":
					if https {
						n.Offer = n.Offer.With(cuventransport.NegRC).With(cuventransport.NegRCG)
					}
				case "on", "all":
					if !https {
						return errors.New("-reliable-carriage requires -https3")
					}
					n.Offer = n.Offer.With(cuventransport.NegRC).With(cuventransport.NegOrd).With(cuventransport.NegRCG)
				default:
					return fmt.Errorf("-reliable-carriage: %q is not auto, off, on or all", *mode)
				}
				// A subsequent configuration must clear a previous lab override.
				cuventransport.SetReliableCarriageAll(*mode == "all")
				return nil
			}
		},
	})
}
