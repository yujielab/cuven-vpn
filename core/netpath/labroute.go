package netpath

import (
	"net/netip"
	"sync/atomic"
)

// labRoute is a lab hook (R18 efficiency): loopback has one interface, so a lab that models two physical paths
// (Wi-Fi and a cellular standby) maps the remote a socket on hint's path dials to that path's own front address.
// Nothing sets it outside tests.
var labRoute atomic.Pointer[func(Hint, netip.AddrPort) netip.AddrPort]

// SetLabRoute installs (or with nil removes) the lab's per-path remote mapping. Lab tests only.
func SetLabRoute(f func(hint Hint, remote netip.AddrPort) netip.AddrPort) {
	if f == nil {
		labRoute.Store(nil)
		return
	}
	labRoute.Store(&f)
}

func routed(hint Hint, remote netip.AddrPort) netip.AddrPort {
	if f := labRoute.Load(); f != nil {
		return (*f)(hint, remote)
	}
	return remote
}
