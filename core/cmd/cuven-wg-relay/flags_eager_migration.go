package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -eager-migration (R18 handover prototype, default off) makes the HTTPS/3 listener follow a client to a new
// address on its first non-probing packet from there, before that address is validated, sending it at most three
// times what it sent until it is (RFC 9000 section 9.3; quic-go's R18 handover patch, cuven_eager.go). A client
// that left Wi-Fi gets its first byte on cellular one round trip sooner. It offers no NEG position: a client that
// moves early gains from it, any other client sees no difference.
func init() {
	registerRelayExtension(relayExtension{
		name: "eager-migration",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("eager-migration", false,
				"with -https3, experimental: follow a client's path migration before the new address is validated, under the 3x anti-amplification limit (R18 handover prototype)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				cuventransport.SetEagerMigration(*on)
				return nil
			}
		},
	})
}
