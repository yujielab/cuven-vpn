package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// parseExitAddresses parses -exit-address: comma-separated addresses of this host (own), at most one per family.
func parseExitAddresses(value string, own map[netip.Addr]bool) ([]netip.Addr, error) {
	if value == "" {
		return nil, nil
	}
	var out []netip.Addr
	seen4, seen6 := false, false
	for _, field := range strings.Split(value, ",") {
		addr, err := netip.ParseAddr(strings.TrimSpace(field))
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, fmt.Errorf("-exit-address: %q is not a global unicast address", field)
		}
		addr = addr.Unmap()
		if !own[addr] {
			return nil, fmt.Errorf("-exit-address: %s is not an address of this host", addr)
		}
		if seen := &seen6; addr.Is4() {
			seen = &seen4
			if *seen {
				return nil, fmt.Errorf("-exit-address: more than one IPv4 address")
			}
			*seen = true
		} else {
			if *seen {
				return nil, fmt.Errorf("-exit-address: more than one IPv6 address")
			}
			*seen = true
		}
		out = append(out, addr)
	}
	return out, nil
}

// hostAddressSet returns the host's interface addresses.
func hostAddressSet() map[netip.Addr]bool {
	own := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return own
	}
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			own[prefix.Addr().Unmap()] = true
		}
	}
	return own
}
