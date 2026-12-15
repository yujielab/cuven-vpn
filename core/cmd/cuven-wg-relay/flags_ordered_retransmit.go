package main

import (
	"flag"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -ordered-retransmit (built in, on by default since R21; =false turns it off) makes the HTTPS/3 listener
// retransmit a stream's lost data lowest offset first (quic-go patch 48, cuven_retransmit.go): after a client's
// path migration a TCP-TERM download resumes with its first missing bytes instead of behind the whole old flight.
// It offers no NEG position: the order of retransmitted STREAM frames is the sender's own choice and any client
// reads it. The switch is the fork's and process-wide, so a relay that also serves Rome orders Rome's stream
// retransmissions the same way. The client's half is core/wg's built-in "ordered-retransmit".
func init() {
	registerRelayExtension(relayExtension{
		name: "ordered-retransmit",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("ordered-retransmit", true,
				"with -https3: retransmit a stream's lost data lowest offset first (a client's network change then resumes a download with its first missing bytes)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				quic.SetOrderedStreamRetransmission(*on)
				return nil
			}
		},
	})
}
