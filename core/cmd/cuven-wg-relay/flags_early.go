package main

import (
	"errors"
	"flag"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 REL-1b 快速恢复连接 (hs, 实验性): -early-data accepts 0-RTT on the HTTPS/3 port (cuventransport
// early_relay.go). Off by default. It offers no NEG position: a client offers 0-RTT only on a ticket this relay
// issued with early data allowed, so a relay without the flag never sees it.

// relayEarlyData is the parsed -early-data, which run reads for HTTPS3Options.EarlyData.
var relayEarlyData bool

// relayEarlyInitiation is the parsed -early-initiation (HTTPS3Options.EarlyInitiation).
var relayEarlyInitiation bool

// relayEarlyWindow is the parsed -early-window (HTTPS3Options.EarlyWindow).
var relayEarlyWindow time.Duration

func init() {
	registerRelayExtension(relayExtension{
		name: "early",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("early-data", true,
				"with -https3, experimental (实验性, 快速恢复连接): accept 0-RTT resumption, with single-use nonces and tickets kept in memory only")
			initiation := fs.Bool("early-initiation", true,
				"with -early-data: forward a client's WireGuard handshake initiation from its 0-RTT flight once the single-use nonce is admitted (WireGuard rejects a repeated initiation), so data flows one round trip sooner")
			window := fs.Duration("early-window", cuventransport.DefaultEarlyWindow,
				"with -early-data: how old a session ticket may be and still carry 0-RTT; above 10m clients must send clock-stamped nonces (within 2 minutes of this host's clock), so 0-RTT works after a long idle; 10m keeps the original rules")
			return func(_ *cuventransport.Negotiation, https bool) error {
				relayEarlyInitiation = *initiation
				relayEarlyWindow = *window
				explicit := false
				fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "early-data" })
				if *on && !https {
					// On by default: without -https3 there is no 0-RTT to accept, so only an explicit
					// -early-data is an error.
					if explicit {
						return errors.New("-early-data needs -https3")
					}
					relayEarlyData = false
					return nil
				}
				relayEarlyData = *on
				return nil
			}
		},
	})
}
