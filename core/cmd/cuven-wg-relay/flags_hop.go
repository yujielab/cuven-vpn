package main

import (
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// The relay flags of endpoint hopping (DESIGN15 I8, WP-HOP; 实验性, off by default):
//
//   - -hop-prefix: the relay's routed IPv6 /64 on which it accepts the carrier at any address (AnyIP: the installer
//     adds the local route; the relay cannot check it). Advertised as v6p.
//   - -hop-ports first-last: a UDP port range the installer redirects to the relay's port. Advertised as hr.
//
// With either set (and -https3), the relay offers NEG hop and grants it with the day's hop secret: hs =
// netpath.HopSecret(the -tls-key private key's DER, today in UTC), he = that day as days since 1970-01-01 (UTC).
// The secret is relay-wide and changes daily, so it identifies no device and needs no storage.
func init() {
	registerRelayExtension(relayExtension{
		name: "hop",
		bits: []cuventransport.NegBit{cuventransport.NegHop},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			var o hopOptions
			fs.StringVar(&o.prefix, "hop-prefix", "",
				"with -https3, experimental: the routed IPv6 /64 the relay accepts on at any address, for endpoint hopping")
			fs.StringVar(&o.ports, "hop-ports", "",
				"with -https3, experimental: first-last, a UDP port range redirected to the relay's port, for endpoint hopping")
			return func(n *cuventransport.Negotiation, https bool) error { return o.apply(fs, n, https) }
		},
	})
}

type hopOptions struct {
	prefix, ports string
}

// hopConfig is what the relay advertises to a session granted hop.
type hopConfig struct {
	prefix netip.Prefix
	ports  cuventransport.PortRange
	key    []byte // The TLS private key's DER.

	mu     sync.Mutex
	day    uint32
	secret [cuventransport.HopSecretSize]byte
}

func parseHopPrefix(v string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(v)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 64 || p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("-hop-prefix: %q is not a masked IPv6 /64", v)
	}
	return p, nil
}

func parseHopPorts(v string) (cuventransport.PortRange, error) {
	first, last, ok := strings.Cut(v, "-")
	a, errA := strconv.ParseUint(first, 10, 16)
	b, errB := strconv.ParseUint(last, 10, 16)
	if !ok || errA != nil || errB != nil || a < 1024 || b < a {
		return cuventransport.PortRange{}, fmt.Errorf("-hop-ports: %q is not first-last with 1024 ≤ first ≤ last ≤ 65535", v)
	}
	return cuventransport.PortRange{First: uint16(a), Last: uint16(b)}, nil
}

// unixDay is t's UTC day as days since 1970-01-01, the he item.
func unixDay(t time.Time) uint32 { return uint32(t.Unix() / 86400) }

// extras fills e's hop items for now: the secret of now's UTC day, computed once a day.
func (c *hopConfig) extras(e *cuventransport.RelayExtras, now time.Time) {
	day := unixDay(now)
	c.mu.Lock()
	if c.day != day {
		copy(c.secret[:], netpath.HopSecret(c.key, now))
		c.day = day
	}
	e.HopSecret, e.HopEpoch = c.secret, day
	c.mu.Unlock()
	e.V6Prefix, e.HopPorts = c.prefix, c.ports
}

// readKeyDER returns the DER of the first PEM block of the -tls-key file.
func readKeyDER(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("endpoint hopping: -tls-key cannot be read")
	}
	block, _ := pem.Decode(data)
	if block == nil || len(block.Bytes) == 0 {
		return nil, errors.New("endpoint hopping: -tls-key holds no PEM key")
	}
	return block.Bytes, nil
}

func (o *hopOptions) apply(fs *flag.FlagSet, n *cuventransport.Negotiation, https bool) error {
	if o.prefix == "" && o.ports == "" {
		return nil
	}
	if !https {
		return errors.New("-hop-prefix and -hop-ports require -https3")
	}
	c := &hopConfig{}
	var err error
	if o.prefix != "" {
		if c.prefix, err = parseHopPrefix(o.prefix); err != nil {
			return err
		}
	}
	if o.ports != "" {
		if c.ports, err = parseHopPorts(o.ports); err != nil {
			return err
		}
	}
	keyFile := ""
	if f := fs.Lookup("tls-key"); f != nil {
		keyFile = f.Value.String()
	}
	if keyFile == "" {
		return errors.New("endpoint hopping needs -tls-key (the hop secret derives from it)")
	}
	if c.key, err = readKeyDER(keyFile); err != nil {
		return err
	}
	n.Offer = n.Offer.With(cuventransport.NegHop)
	previous := n.Extras
	n.Extras = func(granted cuventransport.NegSet) cuventransport.RelayExtras {
		var e cuventransport.RelayExtras
		if previous != nil {
			e = previous(granted)
		}
		if granted.Has(cuventransport.NegHop) {
			c.extras(&e, time.Now())
		}
		return e
	}
	log.Printf("warning: endpoint hopping is experimental; the relay cannot check that %s is routed to it or that %s is redirected to its port",
		o.prefix, o.ports)
	return nil
}
