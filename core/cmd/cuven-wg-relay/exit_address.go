package main

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// parseExitAddresses parses -exit-address: comma-separated addresses of this host (own, read only when the flag is
// set), at most one per family. A host whose addresses cannot be read refuses the flag (fail closed: AF_NETLINK).
func parseExitAddresses(value string, own func() (map[netip.Addr]bool, error)) ([]netip.Addr, error) {
	if value == "" {
		return nil, nil
	}
	ownSet, err := own()
	if err != nil {
		return nil, fmt.Errorf("-exit-address: %w", err)
	}
	var out []netip.Addr
	seen4, seen6 := false, false
	for _, field := range strings.Split(value, ",") {
		addr, err := netip.ParseAddr(strings.TrimSpace(field))
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, fmt.Errorf("-exit-address: %q is not a global unicast address", field)
		}
		addr = addr.Unmap()
		if !ownSet[addr] {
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

// hostAddressSet returns the host's interface addresses (cuventransport.HostAddresses: an error, never an empty set,
// when they cannot be read).
func hostAddressSet() (map[netip.Addr]bool, error) {
	addrs, err := cuventransport.HostAddresses()
	if err != nil {
		return nil, err
	}
	own := map[netip.Addr]bool{}
	for _, a := range addrs {
		own[a] = true
	}
	return own, nil
}
