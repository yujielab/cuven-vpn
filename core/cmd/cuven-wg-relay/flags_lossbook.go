package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// -solomon-lossbook (built in, on by default; =false turns it off) is the loss book of Cuven Solomon's
// loss-tolerant downlink senders (R21, internal/cc/losstol lossbook.go): a loss the peer later acknowledges is
// refunded, and an outage's rounds are not learned as random loss. It is read when a sender is built, so it holds
// for -solomon-cc's setting and for -solomon-cc=off alike. Unit-tested only: =false is the learning before it.
// No NEG position and no wire change: it changes only what this relay's sender learns. Cuven Rome's senders have
// their own switch (-rome-exp cc-lossbook=off). The client's half is core/wg's built-in "lossbook".
func init() {
	registerRelayExtension(relayExtension{
		name: "solomon-lossbook",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("solomon-lossbook", true,
				"Solomon's loss-tolerant downlink senders refund spurious losses and do not learn an outage as random loss (=false: as before)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				losstol.SetLossBook(*on)
				return nil
			}
		},
	})
}
