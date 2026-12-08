package cuventransport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// romeEgress is the Rome server's way out (ROME-v1 §10.2): name resolution, the destination policy and the dialers,
// bound to the exit addresses when they are set.
type romeEgress struct {
	exit4, exit6 netip.Addr // Source addresses of flows; invalid: the system's choice.
	allowSMTP    bool
	allowPrivate bool // Tests only: loopback and private destinations.
	// own is the host's own addresses, read again at most once a minute and failing closed (egressPolicy.isOwn);
	// nil with allowPrivate.
	own         *egressPolicy
	resolver    *net.Resolver
	dialTimeout time.Duration
	lookupWait  time.Duration
	// testDial, set by tests only, replaces the dialer's DialContext.
	testDial func(d *net.Dialer, ctx context.Context, network, address string) (net.Conn, error)
}

// dial connects with d, or with testDial when a test set it.
func (e *romeEgress) dial(d *net.Dialer, ctx context.Context, network, address string) (net.Conn, error) {
	if e.testDial != nil {
		return e.testDial(d, ctx, network, address)
	}
	return d.DialContext(ctx, network, address)
}

var errProhibited = errors.New("Rome egress: destination prohibited")

// prohibitedPrefixes are refused besides what netip's predicates cover: shared address space, IETF protocol
// assignments, benchmarking, documentation, reserved, and the IPv6 IPv4-compatible (deprecated, RFC 4291 §2.5.5.1:
// ::127.0.0.1 and the like), discard, documentation and Teredo ranges.
var prohibitedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// embeddedIPv4 returns the IPv4 address inside an IPv4-mapped, NAT64 (64:ff9b::/96, 64:ff9b:1::/48) or 6to4
// (2002::/16) address.
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	if a.Is4In6() {
		return a.Unmap(), true
	}
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case netip.MustParsePrefix("64:ff9b::/96").Contains(a), netip.MustParsePrefix("64:ff9b:1::/48").Contains(a):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case netip.MustParsePrefix("2002::/16").Contains(a):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

// allowed reports whether a flow may reach addr:port.
func (e *romeEgress) allowed(addr netip.Addr, port uint16, tcp bool) bool {
	if !addr.IsValid() || addr.Zone() != "" || port == 0 {
		return false
	}
	if tcp && port == 25 && !e.allowSMTP {
		return false
	}
	addrs := []netip.Addr{addr.Unmap()}
	if inner, ok := embeddedIPv4(addr); ok {
		addrs = append(addrs, inner)
	}
	for _, a := range addrs {
		if e.allowPrivate {
			continue // tests only: loopback destinations are the test's own servers
		}
		if e.own.isOwn(a) {
			return false
		}
		if a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
			a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return false
		}
		for _, p := range prohibitedPrefixes {
			if p.Contains(a) {
				return false
			}
		}
	}
	return true
}

// resolve returns a destination's allowed addresses, IPv6 and IPv4 interleaved in the resolver's order, or a
// Proxy-Status error type.
func (e *romeEgress) resolve(ctx context.Context, a rome.Authority, tcp bool) ([]netip.Addr, string) {
	if a.Addr.IsValid() {
		if !e.allowed(a.Addr, a.Port, tcp) {
			return nil, rome.ErrProhibited
		}
		return []netip.Addr{a.Addr.Unmap()}, ""
	}
	ctx, cancel := context.WithTimeout(ctx, e.lookupWait)
	defer cancel()
	addrs, err := e.resolver.LookupNetIP(ctx, "ip", a.Host)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && (dnsErr.IsTimeout || errors.Is(err, context.DeadlineExceeded)) {
			return nil, rome.ErrDNSTimeout
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, rome.ErrDNSTimeout
		}
		return nil, rome.ErrDNS
	}
	var v6, v4 []netip.Addr
	refused := false
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !e.allowed(addr, a.Port, tcp) {
			refused = true
			continue
		}
		if addr.Is4() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	var out []netip.Addr
	for i := range max(len(v6), len(v4)) {
		if i < len(v6) {
			out = append(out, v6[i])
		}
		if i < len(v4) {
			out = append(out, v4[i])
		}
	}
	switch {
	case len(out) > 0:
		return out, ""
	case refused:
		return nil, rome.ErrProhibited
	default:
		return nil, rome.ErrDNS
	}
}

// dialer returns a dialer for an address family, bound to the exit address when one is set, whose Control hook
// checks the address actually connected (after any resolution) once more.
func (e *romeEgress) dialer(addr netip.Addr, tcp bool) *net.Dialer {
	d := &net.Dialer{Timeout: e.dialTimeout, KeepAlive: -1}
	if addr.Is4() && e.exit4.IsValid() {
		if tcp {
			d.LocalAddr = &net.TCPAddr{IP: e.exit4.AsSlice()}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: e.exit4.AsSlice()}
		}
	} else if addr.Is6() && e.exit6.IsValid() {
		if tcp {
			d.LocalAddr = &net.TCPAddr{IP: e.exit6.AsSlice()}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: e.exit6.AsSlice()}
		}
	}
	d.Control = func(network, address string, raw syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !e.allowed(ap.Addr(), ap.Port(), tcp) {
			return errProhibited
		}
		if cc := romeEgressCC(); tcp && cc != "" {
			romeSetEgressCC(raw, cc)
		}
		return nil
	}
	return d
}

// dialTCP connects to a destination, racing its addresses 250 ms apart (Happy Eyeballs, RFC 8305), and returns
// the connection or a Proxy-Status error type.
func (e *romeEgress) dialTCP(ctx context.Context, a rome.Authority) (net.Conn, string) {
	addrs, errType := e.resolve(ctx, a, true)
	if errType != "" {
		return nil, errType
	}
	ctx, cancel := context.WithTimeout(ctx, e.dialTimeout)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(addrs))
	next := time.NewTimer(0)
	defer next.Stop()
	started, failed := 0, 0
	var lastErr error
	for {
		select {
		case <-next.C:
			if started < len(addrs) {
				addr := addrs[started]
				started++
				go func() {
					conn, err := e.dial(e.dialer(addr, true), ctx, "tcp", netip.AddrPortFrom(addr, a.Port).String())
					results <- result{conn, err}
				}()
				if started < len(addrs) {
					next.Reset(250 * time.Millisecond)
				}
			}
		case r := <-results:
			if r.err == nil {
				cancel()
				// Close the attempts that may still succeed.
				go func(pending int) {
					for range pending {
						if late := <-results; late.conn != nil {
							late.conn.Close()
						}
					}
				}(started - failed - 1)
				if e.reachedSelf(r.conn) {
					r.conn.Close()
					return nil, rome.ErrProhibited
				}
				return r.conn, ""
			}
			failed++
			lastErr = r.err
			if failed == len(addrs) {
				return nil, classifyDialError(lastErr)
			}
			if failed == started && started < len(addrs) {
				next.Reset(0) // nothing in flight: try the next address at once
			}
		case <-ctx.Done():
			go func(pending int) {
				for range pending {
					if late := <-results; late.conn != nil {
						late.conn.Close()
					}
				}
			}(started - failed)
			if lastErr != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, classifyDialError(lastErr)
			}
			return nil, rome.ErrTimeout
		}
	}
}

// dialUDP opens a UDP socket connected to a destination's first allowed address.
func (e *romeEgress) dialUDP(ctx context.Context, a rome.Authority) (*net.UDPConn, string) {
	addrs, errType := e.resolve(ctx, a, false)
	if errType != "" {
		return nil, errType
	}
	conn, err := e.dial(e.dialer(addrs[0], false), ctx, "udp", netip.AddrPortFrom(addrs[0], a.Port).String())
	if err != nil {
		return nil, classifyDialError(err)
	}
	if e.reachedSelf(conn) {
		conn.Close()
		return nil, rome.ErrProhibited
	}
	return conn.(*net.UDPConn), ""
}

// reachedSelf reports whether a dialed socket reaches the host itself: its local and remote addresses are the same
// (the kernel's choice for one of its own addresses, also one added after the last read of them), or its remote is
// among the host's addresses (failing closed when they cannot be read). Such a destination was not refused before
// the dial only because the address was new: delivered over lo it would bypass the firewall's input rules.
func (e *romeEgress) reachedSelf(conn net.Conn) bool {
	if e.allowPrivate {
		return false
	}
	local, remote := addrOf(conn.LocalAddr()), addrOf(conn.RemoteAddr())
	if !local.IsValid() || !remote.IsValid() {
		return true
	}
	return local == remote || e.own.isOwn(remote)
}

// addrOf returns the IP of a TCP or UDP address, unmapped; invalid for other kinds.
func addrOf(a net.Addr) netip.Addr {
	switch a := a.(type) {
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap()
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// classifyDialError maps a dial error to a Proxy-Status error type.
func classifyDialError(err error) string {
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, errProhibited):
		return rome.ErrProhibited
	case errors.As(err, &dnsErr):
		if dnsErr.IsTimeout {
			return rome.ErrDNSTimeout
		}
		return rome.ErrDNS
	case errors.Is(err, syscall.ECONNREFUSED):
		return rome.ErrRefused
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL):
		return rome.ErrUnroutable
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return rome.ErrTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return rome.ErrTimeout
	}
	return rome.ErrUnavailable
}

// romeStatus is the HTTP status of a Proxy-Status error type (ROME-v1 §6.3).
func romeStatus(errType string) int {
	switch errType {
	case rome.ErrRequest:
		return http.StatusBadRequest
	case rome.ErrProhibited:
		return http.StatusForbidden
	case rome.ErrTerminated:
		return http.StatusGone
	case rome.ErrLimit:
		return http.StatusTooManyRequests
	case rome.ErrTimeout, rome.ErrDNSTimeout:
		return http.StatusGatewayTimeout
	case rome.ErrProxyInternal:
		return http.StatusInternalServerError
	}
	return http.StatusBadGateway
}

// romeUDPError is the ROME_UDP_STATUS error code of a Proxy-Status error type (ROME-v1 §7.1).
func romeUDPError(errType string) uint64 {
	switch errType {
	case "":
		return rome.UDPErrNone
	case rome.ErrRequest:
		return rome.UDPErrRequest
	case rome.ErrProhibited:
		return rome.UDPErrProhibited
	case rome.ErrTerminated:
		return rome.UDPErrTerminated
	case rome.ErrLimit:
		return rome.UDPErrLimit
	case rome.ErrDNS:
		return rome.UDPErrDNS
	case rome.ErrUnroutable:
		return rome.UDPErrUnroutable
	case rome.ErrDNSTimeout, rome.ErrTimeout:
		return rome.UDPErrDNSTimeout
	}
	return rome.UDPErrUnavailable
}
