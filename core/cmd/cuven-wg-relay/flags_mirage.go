package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// mirageOptions holds the -mirage flag (DESIGN14 P3, X4; 实验性, an operator opt-in, never a default).
type mirageOptions struct {
	mode cuventransport.MirageMode
	// twinListen and twinOrigin configure shape T (Origin Twin, 实验性).
	twinListen, twinOrigin string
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

func (m *mirageOptions) registerTwin(flags *flag.FlagSet) {
	flags.StringVar(&m.twinOrigin, "twin-origin", "", "with -https3 and -acme-domain, Origin Twin (experimental): "+
		"connections to -twin-listen without a device token are spliced to this host:port, your own web server, "+
		"whose certificate must cover the -acme-domain")
	flags.StringVar(&m.twinListen, "twin-listen", "", "with -twin-origin, the TCP address of the twin endpoint "+
		"(a second address the domain's DNS points to)")
}

// twin returns shape T's options, or nil; it binds the twin listener.
func (m *mirageOptions) twin(acmeDomain string, tcpTLS *tls.Config) (*cuventransport.TwinOptions, error) {
	if m.twinOrigin == "" && m.twinListen == "" {
		return nil, nil
	}
	if m.twinOrigin == "" || m.twinListen == "" || acmeDomain == "" {
		return nil, errors.New("-twin-origin needs -twin-listen and -acme-domain")
	}
	if host, port, err := net.SplitHostPort(m.twinOrigin); err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("-twin-origin %q is not host:port", m.twinOrigin)
	}
	listener, err := net.Listen("tcp", m.twinListen)
	if err != nil {
		return nil, fmt.Errorf("-twin-listen: %w", err)
	}
	log.Printf("Origin Twin (experimental) listening on TCP %s", listener.Addr())
	return &cuventransport.TwinOptions{Listener: listener, Origin: m.twinOrigin, Domain: acmeDomain, TLS: tcpTLS}, nil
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
