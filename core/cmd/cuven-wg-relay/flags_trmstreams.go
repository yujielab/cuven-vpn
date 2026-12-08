package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -tcp-termination-streams raises an authorized TCP-TERM session's concurrent stream limit (quic-go patch 27,
// cuventransport.TCPTermRaiseStreams) from the listener's 16 to the given number (at most 128). It offers no NEG
// position: the client learns the limit from QUIC's MAX_STREAMS frame. Default 128; 0 keeps the listener's 16.
func init() {
	registerRelayExtension(relayExtension{
		name: "tcp-termination-streams",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			n := fs.Int64("tcp-termination-streams", 128,
				"with -tcp-termination: concurrent TCP connections one session may have terminated at once (quic-go patch 27; max 128; 0: the listener's 16)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				cuventransport.TCPTermRaiseStreams.Store(*n)
				return nil
			}
		},
	})
}
