package main

import (
	"flag"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -ordered-retransmit (experimental, default off) makes the HTTPS/3 listener retransmit a stream's lost
// data lowest offset first (quic-go patch 48, cuven_retransmit.go): after a client's path migration a
// TCP-TERM download resumes with its first missing bytes instead of behind the whole old flight. It offers no NEG
// position: the order of retransmitted STREAM frames is the sender's own choice and any client reads it.
func init() {
	registerRelayExtension(relayExtension{
		name: "ordered-retransmit",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("ordered-retransmit", false,
				"with -https3, experimental: retransmit a stream's lost data lowest offset first (a client's network change then resumes a download with its first missing bytes)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				quic.SetOrderedStreamRetransmission(*on)
				return nil
			}
		},
	})
}
