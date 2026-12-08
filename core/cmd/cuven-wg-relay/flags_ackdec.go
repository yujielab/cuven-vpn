package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -quic-ack-decimation makes the HTTPS/3 listener acknowledge a client's bulk upstream as Chromium does (quic-go
// patch 28, cuventransport.HTTPS3Options.AckDecimation). It offers no NEG position: ACK frequency is each
// receiver's own choice and any client reads it.

// relayAckDecimation is the parsed -quic-ack-decimation, which run reads for HTTPS3Options.AckDecimation.
var relayAckDecimation = defaultRelayAckDecimation

// defaultRelayAckDecimation is the flag's default.
const defaultRelayAckDecimation = false

func init() {
	registerRelayExtension(relayExtension{
		name: "quic-ack-decimation",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("quic-ack-decimation", defaultRelayAckDecimation,
				"with -https3: acknowledge a client's bulk upload every 10 packets or a quarter RTT (quic-go patch 28)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				relayAckDecimation = *on
				return nil
			}
		},
	})
}
