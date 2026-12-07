package cuventransport

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// egressPolicy is where a terminated TCP connection may go (TCP-TERM.md, R1): exactly the WireGuard path's forward
// rules, as one table. The table has two parts:
//   - What cuvenctl's CUVEN-FORWARD drops: link-local IPv4 (169.254.0.0/16, cloud metadata included) and the
//     WireGuard subnets (clients never reach each other). TestEgressMatchesForwardRules reads the rules from
//     scripts/vps/cuvenctl.
//   - What forwarding can never reach: loopback, unspecified, multicast and broadcast, IPv6 link-local, and the
//     relay host's own addresses (packets to them go to INPUT, never FORWARD).
//
// Everything else is allowed: the same reach the WireGuard path has, so termination adds no SSRF surface.
type egressPolicy struct {
	deny []netip.Prefix
	// allow exempts prefixes from deny and from the own-address rule (RelayConfig.EgressAllow: tests and the lab).
	allow []netip.Prefix
	// own reports the host's own addresses, refreshed at most once a minute.
	mu      sync.Mutex
	own     map[netip.Addr]bool
	ownAt   time.Time
	ownFunc func() []netip.Addr
}

// forwardDrops are cuvenctl's CUVEN-FORWARD destination drops (firewall_family): keep the two in step.
var forwardDrops = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
}

// wireGuardSubnets are the tunnel's client subnets (cuvenctl NET4, NET6): CUVEN-FORWARD drops wg-cuven to wg-cuven.
var wireGuardSubnets = []netip.Prefix{
	netip.MustParsePrefix("10.66.66.0/24"),
	netip.MustParsePrefix("fd66:66::/64"),
}

// neverForwarded are the destinations forwarding never reaches.
var neverForwarded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// newEgress builds a relay's egress policy.
var newEgress = newEgressPolicy

func newEgressPolicy() *egressPolicy {
	deny := append(append(append([]netip.Prefix(nil), forwardDrops...), wireGuardSubnets...), neverForwarded...)
	return &egressPolicy{deny: deny, ownFunc: hostAddresses}
}

// allowed reports whether the relay may connect to destination.
func (p *egressPolicy) allowed(destination netip.AddrPort) bool {
	addr := destination.Addr().Unmap()
	if !addr.IsValid() || destination.Port() == 0 || addr.Zone() != "" {
		return false
	}
	for _, prefix := range p.allow {
		if prefix.Contains(addr) {
			return true
		}
	}
	for _, prefix := range p.deny {
		if prefix.Contains(addr) {
			return false
		}
	}
	return !p.isOwn(addr)
}

func (p *egressPolicy) isOwn(addr netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.own == nil || time.Since(p.ownAt) >= time.Minute {
		p.own = map[netip.Addr]bool{}
		for _, a := range p.ownFunc() {
			p.own[a.Unmap()] = true
		}
		p.ownAt = time.Now()
	}
	return p.own[addr]
}

// hostAddresses lists the host's interface addresses.
func hostAddresses() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, prefix.Addr())
		}
	}
	return out
}
