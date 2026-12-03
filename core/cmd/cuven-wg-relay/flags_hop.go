package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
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
// netpath.HopSecret(the private key TLS loads from -tls-cert/-tls-key, as PKCS#8 DER, today in UTC), he = that day
// as days since 1970-01-01 (UTC). The key is the one tls.LoadX509KeyPair loads, so other PEM blocks in the file (EC
// PARAMETERS, a certificate) never stand in for it, and its encoding (SEC1 or PKCS#8) does not matter. The secret is
// relay-wide and changes daily, so it identifies no device and needs no storage. Not with -acme-domain: the
// certificate manager's key changes at every renewal, and the hop secret must come from a key the operator keeps.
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

// unroutablePrefixes are global-looking IPv6 ranges a relay's /64 can never be in: documentation (RFC 3849,
// RFC 9637), NAT64 (well-known and local-use), discard, Teredo and benchmarking (2001::/23, IANA special-purpose),
// 6to4 and SRv6 SIDs.
var unroutablePrefixes = []netip.Prefix{
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("5f00::/16"),
}

// parseHopPrefix accepts a masked, global unicast IPv6 /64 outside private (ULA) and special ranges, which the v6p
// item can carry.
func parseHopPrefix(v string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(v)
	special := false
	for _, u := range unroutablePrefixes {
		special = special || (err == nil && u.Overlaps(p))
	}
	if err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() == 64 && p.Masked() == p &&
		p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() && !special {
		e := cuventransport.RelayExtras{Granted: cuventransport.NegSetOf(cuventransport.NegHop), V6Prefix: p}
		if strings.Contains(e.Header(), "v6p=") {
			return p, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("-hop-prefix: %q is not a masked, global unicast IPv6 /64 outside private and special ranges", v)
}

// reservedPorts are ports a hop range must not redirect: WireGuard's own and the relay's upstream and listen ports.
func parseHopPorts(v string, reserved ...uint16) (cuventransport.PortRange, error) {
	first, last, ok := strings.Cut(v, "-")
	a, errA := strconv.ParseUint(first, 10, 16)
	b, errB := strconv.ParseUint(last, 10, 16)
	if !ok || errA != nil || errB != nil || a < 1024 || b < a {
		return cuventransport.PortRange{}, fmt.Errorf("-hop-ports: %q is not first-last with 1024 ≤ first ≤ last ≤ 65535", v)
	}
	for _, port := range append(reserved, 51820) {
		if port != 0 && uint64(port) >= a && uint64(port) <= b {
			return cuventransport.PortRange{}, fmt.Errorf("-hop-ports: %q includes port %d, which must never be redirected", v, port)
		}
	}
	return cuventransport.PortRange{First: uint16(a), Last: uint16(b)}, nil
}

// flagPort returns the port of the host:port flag name, or 0.
func flagPort(fs *flag.FlagSet, name string) uint16 {
	f := fs.Lookup(name)
	if f == nil {
		return 0
	}
	ap, err := netip.ParseAddrPort(f.Value.String())
	if err != nil {
		if _, port, ok := strings.Cut(f.Value.String(), ":"); ok {
			if n, err := strconv.ParseUint(port, 10, 16); err == nil {
				return uint16(n)
			}
		}
		return 0
	}
	return ap.Port()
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

// hopKey returns the private key TLS loads from certFile and keyFile, as PKCS#8 DER.
func hopKey(certFile, keyFile string) ([]byte, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("endpoint hopping: -tls-cert and -tls-key cannot be loaded")
	}
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil || len(der) == 0 {
		return nil, errors.New("endpoint hopping: the -tls-key key cannot be encoded")
	}
	return der, nil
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
		if c.ports, err = parseHopPorts(o.ports, flagPort(fs, "upstream"), flagPort(fs, "listen")); err != nil {
			return err
		}
	}
	value := func(name string) string {
		if f := fs.Lookup(name); f != nil {
			return f.Value.String()
		}
		return ""
	}
	if value("acme-domain") != "" {
		return errors.New("endpoint hopping needs -tls-cert and -tls-key, not -acme-domain: the hop secret derives from a key the operator keeps")
	}
	if value("tls-cert") == "" || value("tls-key") == "" {
		return errors.New("endpoint hopping needs -tls-cert and -tls-key (the hop secret derives from the key)")
	}
	if c.key, err = hopKey(value("tls-cert"), value("tls-key")); err != nil {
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
	var unchecked []string
	if o.prefix != "" {
		unchecked = append(unchecked, o.prefix+" is routed to it")
	}
	if o.ports != "" {
		unchecked = append(unchecked, o.ports+" is redirected to its port")
	}
	log.Printf("warning: endpoint hopping is experimental; the relay cannot check that %s", strings.Join(unchecked, " or that "))
	return nil
}
