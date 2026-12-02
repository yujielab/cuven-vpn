package main

import (
	"errors"
	"flag"
	"fmt"
	"log"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// mirageOptions holds the -mirage flag (DESIGN14 P3, X4; 实验性, an operator opt-in, never a default).
type mirageOptions struct {
	mode cuventransport.MirageMode
}

func (m *mirageOptions) register(flags *flag.FlagSet) {
	flags.Func("mirage", "with -https3 and the TCP decoy, Mirage on the TCP port (experimental): off (default); "+
		"compat checks ClientHellos for device tokens and only counts which keys were seen; strict sends TCP "+
		"connections without a token to the decoy and the enrollment routes only (old apps cannot connect over "+
		"TCP; the QUIC port is not covered yet; offer it only once compat shows every key covered)", func(value string) error {
		switch value {
		case "off":
			m.mode = cuventransport.MirageOff
		case "compat":
			m.mode = cuventransport.MirageCompat
		case "strict":
			m.mode = cuventransport.MirageStrict
		default:
			return fmt.Errorf("-mirage %q: want off, compat or strict", value)
		}
		return nil
	})
}

// check validates the mode against the other options: Mirage works on the TCP port only.
func (m *mirageOptions) check(tcpDecoy bool) error {
	if m.mode != cuventransport.MirageOff && !tcpDecoy {
		return errors.New("-mirage requires the TCP decoy")
	}
	return nil
}

// report logs Mirage's coverage: counts only, never a key or an address.
func (m *mirageOptions) report(c cuventransport.MirageCoverage) {
	log.Printf("Mirage: %d of %d relay keys seen with a device token since start", c.Covered, c.Keys)
}
