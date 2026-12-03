package resolver

import (
	"encoding/binary"
	"net/netip"
)

// 局域网重绑定防护 (DESIGN13 §3.13): a public name whose answer holds only private addresses (RFC 1918, RFC 6598,
// ULA, link-local) is how a web page reaches the router or a printer through the browser (DNS rebinding). The
// resolver counts such answers (ON) and, with the experimental switch, answers them with no data. Loopback is not
// counted (the packet policy blocks it anyway, and in-app local servers use it); local zones (.local, home.arpa, the
// reverse zones answered locally) never reach this check; a compiled allow list keeps the self-hosted services that
// rely on it working. Block applies only where the mode lets the device reach its LAN (标准 with LAN allowed): with
// the LAN blocked, the packet policy already stops the connection.

// RebindMode says what the guard does.
type RebindMode uint8

const (
	// RebindCount counts private-only answers and passes them.
	RebindCount RebindMode = iota
	// RebindBlock answers them with no data (实验性).
	RebindBlock
	// RebindOff neither counts nor blocks.
	RebindOff
)

// rebindAllow are zones whose names legitimately resolve to private addresses (router setup pages, media servers,
// certificate-backed LAN names). A name matches a zone it equals or ends in. Services that map any name to any address
// (nip.io, sslip.io) and open dynamic-DNS zones are left out on purpose: an attacker can make them point anywhere.
var rebindAllow = map[string]struct{}{
	"routerlogin.net":   {},
	"routerlogin.com":   {},
	"tplinkwifi.net":    {},
	"tplinklogin.net":   {},
	"miwifi.com":        {},
	"plex.direct":       {},
	"local":             {},
	"lan":               {},
	"internal":          {},
	"home.arpa":         {},
	"fritz.box":         {},
	"localhost":         {},
	"airport.apple":     {},
	"asusrouter.com":    {},
	"repeater.asus.com": {},
}

func rebindAllowed(name []byte) bool {
	for i := 0; ; {
		if _, ok := rebindAllow[string(name[i:])]; ok {
			return true
		}
		dot := -1
		for j := i; j < len(name); j++ {
			if name[j] == '.' {
				dot = j
				break
			}
		}
		if dot < 0 {
			return false
		}
		i = dot + 1
	}
}

// privateOnly reports whether the answer section of msg (parsed in m) holds at least one A or AAAA record and every
// one of them is a private, non-loopback address.
func privateOnly(msg []byte, m *message) bool {
	off := m.sections
	seen := false
	for range m.h.an {
		var err error
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return false
		}
		rtype := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		rdata := msg[off+10:]
		if rdlen > len(rdata) {
			return false
		}
		rdata = rdata[:rdlen]
		off += 10 + rdlen
		var addr netip.Addr
		switch {
		case rtype == typeA && rdlen == 4:
			addr = netip.AddrFrom4([4]byte(rdata))
		case rtype == typeAAAA && rdlen == 16:
			addr = netip.AddrFrom16([16]byte(rdata)).Unmap()
		default:
			continue
		}
		seen = true
		if !privateAddr(addr) {
			return false
		}
	}
	return seen
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	nat64 = netip.MustParsePrefix("64:ff9b::/96") // RFC 6052 well-known prefix: DNS64 synthesizes IPv4 into it
)

// privateAddr: an address only a local network reaches. Loopback is excluded (the policy blocks it), and so are the
// unspecified addresses a filtering resolver answers for blocked names (they are not rebinding). A DNS64 address is
// judged by the IPv4 address it carries.
func privateAddr(a netip.Addr) bool {
	if a.Is6() && nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	if a.IsLoopback() || a.IsUnspecified() {
		return false
	}
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a.Is4() && cgnat.Contains(a)
}
