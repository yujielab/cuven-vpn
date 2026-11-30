package tunnel

import "net/netip"

var (
	sharedIPv4     = netip.MustParsePrefix("100.64.0.0/10")
	localIPv4      = netip.MustParsePrefix("0.0.0.0/8")
	broadcastIPv4  = netip.MustParseAddr("255.255.255.255")
	wellKnownNAT64 = netip.MustParsePrefix("64:ff9b::/96")
	localNAT64     = netip.MustParsePrefix("64:ff9b:1::/48")
)

// IsAlwaysBlocked reports whether address is never a valid relay destination,
// whatever the BlockLAN setting: loopback, unspecified, link-local unicast
// (169.254.0.0/16 and fe80::/10, which includes cloud metadata services),
// multicast, the limited broadcast address and 0.0.0.0/8. IPv4-mapped and
// well-known NAT64 forms of these addresses are blocked too. RFC 6052 does not
// allow the well-known prefix to carry non-global IPv4 addresses. An address
// in the local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215) is blocked when its
// last 32 bits, the IPv4 address a /96 translation prefix embeds there, are
// blocked; other embeddings in that prefix are not recognized.
func IsAlwaysBlocked(address netip.Addr) bool {
	address = embeddedIPv4(address)
	if localNAT64.Contains(address) {
		bytes := address.As16()
		if isAlwaysBlockedAddress(netip.AddrFrom4([4]byte(bytes[12:]))) {
			return true
		}
	}
	return isAlwaysBlockedAddress(address)
}

func isAlwaysBlockedAddress(address netip.Addr) bool {
	return !address.IsValid() || address.IsLoopback() || address.IsUnspecified() ||
		address.IsLinkLocalUnicast() || address.IsMulticast() || address == broadcastIPv4 ||
		localIPv4.Contains(address)
}

// IsAlwaysBlockedPacket reports whether an outbound IPv4 or IPv6 packet has a
// destination that IsAlwaysBlocked rejects. A packet whose destination cannot
// be read is reported as blocked.
func IsAlwaysBlockedPacket(packet []byte) bool {
	address, ok := packetDestination(packet)
	return !ok || IsAlwaysBlocked(address)
}

// IsLocalDestination reports whether address belongs to a local IP range. It
// includes every address that IsAlwaysBlocked rejects.
func IsLocalDestination(address netip.Addr) bool {
	address = embeddedIPv4(address)
	return IsAlwaysBlocked(address) || address.IsPrivate() || sharedIPv4.Contains(address) ||
		localNAT64.Contains(address)
}

// IsLANPacket reports whether an IPv4 or IPv6 packet has a local destination.
func IsLANPacket(packet []byte) bool {
	address, ok := packetDestination(packet)
	return ok && IsLocalDestination(address)
}

// embeddedIPv4 returns the IPv4 address carried by an IPv4-mapped or
// well-known NAT64 address, and any other address unchanged.
func embeddedIPv4(address netip.Addr) netip.Addr {
	address = address.Unmap()
	if wellKnownNAT64.Contains(address) {
		bytes := address.As16()
		address = netip.AddrFrom4([4]byte(bytes[12:]))
	}
	return address
}

func packetDestination(packet []byte) (netip.Addr, bool) {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(packet[16:20])), true
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(packet[24:40])), true
	default:
		return netip.Addr{}, false
	}
}
