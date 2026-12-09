package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"slices"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// 备用服务器地址 (security review M6): with -alternate-endpoint, the relay offers alt and sends its alternate
// addresses (the same relay identity and keys at other addresses) inside the tunnel, as Cuven-Relay-X's ae item, to
// each authorized session that asks. No code carries them, so a leaked code no longer exposes them; a device learns
// them on its first connect and refreshes them on every later one.
func init() {
	registerRelayExtension(relayExtension{
		name: "alt",
		bits: []cuventransport.NegBit{cuventransport.NegAlt},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			var endpoints stringList
			fs.Var(&endpoints, "alternate-endpoint", "with -https3, an alternate address of this relay as IP:port "+
				"(repeatable, at most 4), sent inside the tunnel to connected devices, which fail over to it when "+
				"this address is blocked (备用服务器地址); never written into codes")
			return func(n *cuventransport.Negotiation, https bool) error {
				if len(endpoints) == 0 {
					return nil
				}
				if !https {
					return errors.New("-alternate-endpoint requires -https3")
				}
				list, err := parseAlternateEndpointFlags(endpoints)
				if err != nil {
					return err
				}
				n.Offer = n.Offer.With(cuventransport.NegAlt)
				previous := n.Extras
				n.Extras = func(granted cuventransport.NegSet) cuventransport.RelayExtras {
					var e cuventransport.RelayExtras
					if previous != nil {
						e = previous(granted)
					}
					e.Alternates = list
					return e
				}
				return nil
			}
		},
	})
}

// parseAlternateEndpointFlags checks -alternate-endpoint's values: numeric IP:port, distinct, at most
// MaxRelayAlternates, none unspecified, multicast, link-local, zoned or IPv4-mapped.
func parseAlternateEndpointFlags(values []string) ([cuventransport.MaxRelayAlternates]netip.AddrPort, error) {
	var list [cuventransport.MaxRelayAlternates]netip.AddrPort
	if len(values) > cuventransport.MaxRelayAlternates {
		return list, fmt.Errorf("-alternate-endpoint takes at most %d addresses", cuventransport.MaxRelayAlternates)
	}
	for i, v := range values {
		a, err := netip.ParseAddrPort(v)
		addr := a.Addr()
		if err != nil || a.Port() == 0 || addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() ||
			addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			return list, fmt.Errorf("-alternate-endpoint %q: want a numeric IP:port that can be dialed", v)
		}
		if slices.Contains(list[:i], a) {
			return list, fmt.Errorf("-alternate-endpoint %q given twice", v)
		}
		list[i] = a
	}
	return list, nil
}
