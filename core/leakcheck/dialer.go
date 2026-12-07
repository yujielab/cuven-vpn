package leakcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// BoundDialer returns a Dialer whose sockets are bound to one interface before they connect or send: by index on
// iOS and macOS (IP_BOUND_IF, IPV6_BOUND_IF), by name on Linux (SO_BINDTODEVICE). A socket that cannot be bound
// fails, so a probe never silently takes the default route.
func BoundDialer(ifname string, ifindex int) Dialer { return boundDialer{ifname, ifindex} }

type boundDialer struct {
	name  string
	index int
}

func (b boundDialer) control(network, _ string, c syscall.RawConn) error {
	ipv6 := network == "tcp6" || network == "udp6"
	var err error
	if cerr := c.Control(func(fd uintptr) { err = bind(fd, ipv6, b.index, b.name) }); cerr != nil {
		return fmt.Errorf("%w: %w", errBind, cerr)
	}
	if err != nil && !errors.Is(err, errUnbound) {
		return fmt.Errorf("%w: %w", errBind, err)
	}
	return err
}

func (b boundDialer) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	network := "tcp4"
	if addr.Addr().Is6() && !addr.Addr().Is4In6() {
		network = "tcp6"
	}
	d := net.Dialer{Control: b.control}
	return d.DialContext(ctx, network, addr.String())
}

func (b boundDialer) DialUDP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	network := "udp4"
	if addr.Addr().Is6() && !addr.Addr().Is4In6() {
		network = "udp6"
	}
	d := net.Dialer{Control: b.control}
	return d.DialContext(ctx, network, addr.String())
}

// errUnbound refuses a binding that would leave the socket on the default route (a false pass); errBind wraps a
// binding the system refused.
var (
	errUnbound = errors.New("leakcheck: no interface to bind to")
	errBind    = errors.New("leakcheck: cannot bind to the interface")
)

// PlainDialer is an unbound Dialer (tests, and the lab when the netns itself is the binding).
var PlainDialer Dialer = plainDialer{}

type plainDialer struct{}

func (plainDialer) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr.String())
}

func (plainDialer) DialUDP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "udp", addr.String())
}
