package main

import (
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
)

// personaOptions holds the server-persona flag (DESIGN14 P4b, X5; cuventransport/persona.go).
type personaOptions struct {
	off bool
	// padChain is P4c's target chain length in bytes (0: off; 实验性).
	padChain int
	// firstFlightPadding adds P5c's random-length Cuven-Relay-P to carrier responses (实验性).
	firstFlightPadding bool
	// h2lite serves HTTP/2 on the TCP port with Cuven's own server (D14-P5b relay, 实验性).
	h2lite bool
	// siteSeed is -decoy-site-seed: the seed file of the generated default site (DESIGN19 PROBE-2).
	siteSeed string
	// serverHeader is -server-header (DESIGN19 PROBE-2).
	serverHeader string
}

func (p *personaOptions) register(flags *flag.FlagSet) {
	flags.BoolFunc("server-persona", "with -https3, align the stack values a prober sees with a common Go web server "+
		"(Alt-Svc, TLS 1.2 for the decoy only, key exchange groups, QUIC limits, static decoy responses); "+
		"default true, false keeps the values of earlier relays", func(value string) error {
		on, err := strconv.ParseBool(value)
		p.off = !on
		return err
	})
	flags.IntVar(&p.padChain, "pad-chain", 0, "with -https3 and -tls-cert, append a padding certificate after the "+
		"pinned leaf so the chain is this many DER bytes, e.g. the length of the decoy domain's CA chain "+
		"(experimental; the pin and saved QR codes are unchanged; 0 is off)")
	flags.BoolVar(&p.h2lite, "h2lite-relay", false, "with -https3, serve HTTP/2 on the TCP port with Cuven's own "+
		"HTTP/2 server: the common server's 1 MiB windows for everyone, raised for authorized carriers only "+
		"(experimental)")
	flags.StringVar(&p.siteSeed, "decoy-site-seed", "", "with -https3 and neither -decoy-url nor -decoy-dir, "+
		"serve a small website generated from the seed in this file (created with a random seed if missing; "+
		"every install's site differs), with its own 404 page, instead of an empty site")
	flags.StringVar(&p.serverHeader, "server-header", "", "with -https3, send this Server header on every static or "+
		"default decoy answer over HTTP/1.1, HTTP/2 and HTTP/3 (experimental; empty sends none, as today)")
	flags.BoolVar(&p.firstFlightPadding, "first-flight-padding", false, "with -https3, give carrier responses a "+
		"random-length header so their length varies (experimental; clients ignore it)")
}

// check validates -pad-chain against the certificate source: a CA chain from ACME needs no padding.
func (p *personaOptions) check(acmeDomain string) error {
	switch {
	case p.padChain < 0 || p.padChain > maxPadChain:
		return fmt.Errorf("-pad-chain must be between 0 and %d", maxPadChain)
	case len(p.serverHeader) > 64 || strings.IndexFunc(p.serverHeader, func(c rune) bool { return c < 0x21 && c != ' ' || c > 0x7e }) >= 0:
		return errors.New("-server-header must be printable ASCII, at most 64 characters")
	case p.padChain > 0 && acmeDomain != "":
		return errors.New("-pad-chain applies to a -tls-cert certificate, not to -acme-domain")
	}
	return nil
}
