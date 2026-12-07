package main

import (
	"errors"
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 REL-1b 快速恢复连接 (hs, 实验性): -early-data accepts 0-RTT on the HTTPS/3 port (cuventransport
// early_relay.go). Off by default. It offers no NEG position: a client offers 0-RTT only on a ticket this relay
// issued with early data allowed, so a relay without the flag never sees it.

// relayEarlyData is the parsed -early-data, which run reads for HTTPS3Options.EarlyData.
var relayEarlyData bool

func init() {
	registerRelayExtension(relayExtension{
		name: "early",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("early-data", false,
				"with -https3, experimental (实验性, 快速恢复连接): accept 0-RTT resumption, with single-use nonces and tickets kept in memory only")
			return func(_ *cuventransport.Negotiation, https bool) error {
				if *on && !https {
					return errors.New("-early-data needs -https3")
				}
				relayEarlyData = *on
				return nil
			}
		},
	})
}
