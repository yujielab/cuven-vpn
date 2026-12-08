package netpath

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// notSentLowat is the TCP_NOTSENT_LOWAT carrier sockets use.
const notSentLowat = 16384

// DialTCP connects to remote the way a browser does, with the socket bound to
// hint's interface on Darwin, no TCP keep-alive probes (nothing is sent while
// idle) and TCP_NOTSENT_LOWAT of 16 KiB where the system supports it.
func DialTCP(ctx context.Context, remote netip.AddrPort, hint Hint) (*net.TCPConn, error) {
	remote = routed(hint, remote) // lab hook; the identity outside tests
	network := "tcp6"
	if remote.Addr().Unmap().Is4() {
		network = "tcp4"
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	}
	dial := func(bind bool) (net.Conn, error) {
		dialer := net.Dialer{KeepAlive: -1}
		dialer.Control = func(_, _ string, raw syscall.RawConn) error {
			if bind {
				if err := bindToInterface(raw, network == "tcp6", hint.Index); err != nil {
					return err
				}
			}
			setNotSentLowat(raw, notSentLowat)
			return nil
		}
		return dialer.DialContext(ctx, network, remote.String())
	}
	bind := bindInterfaces && hint.Index > 0 && canBindInterface
	conn, err := dial(bind)
	if err != nil && bind && ctx.Err() == nil && unboundRetry(err) {
		conn, err = dial(false)
	}
	if err != nil {
		// The error names the stage and the cause, never the address.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("Cuven TCP connect: %w", ctxErr)
		}
		if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Err != nil {
			return nil, fmt.Errorf("Cuven TCP connect: %w", opErr.Err)
		}
		return nil, errors.New("Cuven TCP connect failed")
	}
	tcp := conn.(*net.TCPConn)
	_ = tcp.SetNoDelay(true)
	return tcp, nil
}

// DialUDP opens a connected UDP socket to remote, bound to hint's interface on Darwin when hint names one (and
// retried unbound when the system refuses the binding). Exempt (direct) flows pass a hint without an interface:
// with includeAllNetworks the system only lets a provider use the default interface.
func DialUDP(ctx context.Context, remote netip.AddrPort, hint Hint) (*net.UDPConn, error) {
	network := "udp6"
	if remote.Addr().Unmap().Is4() {
		network = "udp4"
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	}
	dial := func(bind bool) (net.Conn, error) {
		dialer := net.Dialer{}
		if bind {
			dialer.Control = func(_, _ string, raw syscall.RawConn) error {
				return bindToInterface(raw, network == "udp6", hint.Index)
			}
		}
		return dialer.DialContext(ctx, network, remote.String())
	}
	bind := bindInterfaces && hint.Index > 0 && canBindInterface
	conn, err := dial(bind)
	if err != nil && bind && ctx.Err() == nil && unboundRetry(err) {
		conn, err = dial(false)
	}
	if err != nil {
		return nil, errors.New("Cuven UDP socket failed")
	}
	return conn.(*net.UDPConn), nil
}
