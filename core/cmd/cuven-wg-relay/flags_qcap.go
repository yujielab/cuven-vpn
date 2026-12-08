package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -downlink-queue-cap puts the relay's BBRv1-family downlink controllers under the queue cap
// (cuventransport.DownlinkQueueCap, core/internal/cc/qcap). It offers no NEG position: a sender's congestion
// controller is its own choice. Default off (r18 proposal).
func init() {
	registerRelayExtension(relayExtension{
		name: "downlink-queue-cap",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("downlink-queue-cap", false,
				"with -https3: bound the download's standing queue to about an eighth of the path's minimum RTT (experimental; BBRv1 and losstol sessions)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				cuventransport.DownlinkQueueCap.Store(*on)
				return nil
			}
		},
	})
}
