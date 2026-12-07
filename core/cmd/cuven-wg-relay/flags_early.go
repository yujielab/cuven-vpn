package main

import (
	"errors"
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 REL-1b 快速恢复连接 (hs, 实验性): -early-data accepts 0-RTT on the HTTPS/3 port (cuventransport
// early_relay.go). On by default (Solomon push, owner-approved); -early-data=false turns it off. Without -https3 it
// does nothing. It offers no NEG position: a client offers 0-RTT only on a ticket this relay
// issued with early data allowed, so a relay without the flag never sees it.

// relayEarlyData is the parsed -early-data, which run reads for HTTPS3Options.EarlyData.
var relayEarlyData bool

func init() {
	registerRelayExtension(relayExtension{
		name: "early",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("early-data", true,
				"with -https3 (快速恢复连接, on by default): accept 0-RTT resumption, with single-use nonces and tickets kept in memory only; =false turns it off")
			explicit := false
			return func(_ *cuventransport.Negotiation, https bool) error {
				fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "early-data" })
				if *on && !https && explicit {
					return errors.New("-early-data needs -https3")
				}
				relayEarlyData = *on && https
				return nil
			}
		},
	})
}
