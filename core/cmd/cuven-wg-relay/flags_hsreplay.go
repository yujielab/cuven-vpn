package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -handshake-replay (built in, on by default; -handshake-replay=false turns it off) answers a client's resent WireGuard handshake initiation with the
// response the server already gave, when that response was lost on the way to the client: the server drops the
// byte-identical copy as a replay, so the client otherwise waits for WireGuard's 5 s retransmission
// (cuventransport/relay_hsreplay.go). It offers no NEG position and needs no client change.
func init() {
	registerRelayExtension(relayExtension{
		name: "handshake-replay",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("handshake-replay", true, "answer a resent WireGuard handshake initiation with "+
				"the response the server already gave, so a response lost on the way to the client costs one resend "+
				"wait instead of WireGuard's 5 s")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				cuventransport.HandshakeReplay.Store(*on)
				return nil
			}
		},
	})
}
