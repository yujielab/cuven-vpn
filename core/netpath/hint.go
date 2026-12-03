// Package netpath opens carrier sockets on the network iOS reports, keeps QUIC
// connections alive across network changes and detects silent paths.
package netpath

import (
	"errors"
	"net/netip"
	"strconv"
)

// InterfaceType is the kind of physical interface iOS reported.
type InterfaceType uint8

const (
	InterfaceOther    InterfaceType = 0
	InterfaceWiFi     InterfaceType = 1
	InterfaceCellular InterfaceType = 2
	InterfaceWired    InterfaceType = 3
)

// Flags describe a path, as the flags argument of mobile.Engine.NetworkChanged.
const (
	FlagExpensive   = 1 << 0 // NWPath.isExpensive
	FlagConstrained = 1 << 1 // NWPath.isConstrained (Low Data Mode)
	FlagIPv4        = 1 << 2 // NWPath.supportsIPv4
	FlagIPv6        = 1 << 3 // NWPath.supportsIPv6
)

// Hint is the physical path iOS reported last. The zero Hint means unknown:
// sockets follow the default route and every address family is tried.
type Hint struct {
	Available bool
	// Name is the interface name, such as "en0" or "pdp_ip0". It stays in
	// memory and is never logged.
	Name string
	// Index is the interface index; above zero it binds new sockets on Darwin.
	Index int
	Type  InterfaceType
	Flags int64
	// Network tells networks on one interface apart, such as two Wi-Fi
	// networks on en0. It is an opaque digest of the network's default
	// gateway, salted once per process, or "" when unknown; it never holds
	// an address, stays in memory and is never logged.
	Network string
}

// Supports reports whether the path can reach addr's family. A hint without
// either family flag supports both.
func (h Hint) Supports(addr netip.Addr) bool {
	if h.Flags&(FlagIPv4|FlagIPv6) == 0 {
		return true
	}
	if addr.Unmap().Is4() {
		return h.Flags&FlagIPv4 != 0
	}
	return h.Flags&FlagIPv6 != 0
}

// Expensive reports a cellular or hotspot path.
func (h Hint) Expensive() bool { return h.Flags&FlagExpensive != 0 }

// Constrained reports Low Data Mode.
func (h Hint) Constrained() bool { return h.Flags&FlagConstrained != 0 }

// SameInterface reports whether h and other name the same usable interface.
// Network is not compared: another network on the same interface does not
// move a carrier.
func (h Hint) SameInterface(other Hint) bool {
	return h.Available == other.Available && h.Name == other.Name && h.Index == other.Index
}

// Key identifies the network for per-network carrier memory: "type/name",
// or "type/name/network" when Network is known. It never contains an SSID
// or an address.
func (h Hint) Key() string {
	key := strconv.Itoa(int(h.Type)) + "/" + h.Name
	if h.Network != "" {
		key += "/" + h.Network
	}
	return key
}

// ErrMigrationUnsupported is returned when a connection cannot move to a new
// path; the caller reconnects instead.
var ErrMigrationUnsupported = errors.New("connection cannot migrate to a new path")
