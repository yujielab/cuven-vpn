package main

import (
	"flag"
	"strconv"
)

// personaOptions holds the server-persona flag (DESIGN14 P4b, X5; cuventransport/persona.go).
type personaOptions struct {
	off bool
}

func (p *personaOptions) register(flags *flag.FlagSet) {
	flags.BoolFunc("server-persona", "with -https3, align the stack values a prober sees with a common Go web server "+
		"(Alt-Svc, TLS 1.2 for the decoy only, key exchange groups, QUIC limits, static decoy responses); "+
		"default true, false keeps the values of earlier relays", func(value string) error {
		on, err := strconv.ParseBool(value)
		p.off = !on
		return err
	})
}
