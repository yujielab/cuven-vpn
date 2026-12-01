package hy2

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

const (
	addressAttemptDelay = 250 * time.Millisecond
	maxAddressAttempts  = 4
)

// quicPath is one QUIC connection with the transport and swappable socket
// it owns.
type quicPath struct {
	conn      *quic.Conn
	transport *quic.Transport
	socket    *netpath.SwapConn
}

// close closes the connection, the transport and the socket, in that order.
func (p *quicPath) close(code quic.ApplicationErrorCode) error {
	err := p.conn.CloseWithError(code, "")
	_ = p.transport.Close()
	_ = p.socket.Close()
	return err
}

func dialQUIC(ctx context.Context, host, port string, hint netpath.Hint, tlsConfig *tls.Config, config *quic.Config) (*quicPath, error) {
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, errors.New("invalid Hysteria server port")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return dialPath(ctx, netip.AddrPortFrom(address.Unmap(), uint16(portNumber)), hint, tlsConfig, config)
	}
	// Resolve before allocating UDP sockets so DNS shares the connection deadline.
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, errors.New("Hysteria server has no IP addresses")
	}
	if len(addresses) == 1 {
		return dialPath(ctx, netip.AddrPortFrom(addresses[0].Unmap(), uint16(portNumber)), hint, tlsConfig, config)
	}
	// Prefer the system resolver's first result and stagger the other family
	// next. A broken IPv6 or IPv4 path will cost one short delay on mobile.
	for index := 1; index < len(addresses); index++ {
		if addresses[index].Unmap().Is4() != addresses[0].Unmap().Is4() {
			otherFamily := addresses[index]
			copy(addresses[2:index+1], addresses[1:index])
			addresses[1] = otherFamily
			break
		}
	}
	addresses = addresses[:min(len(addresses), maxAddressAttempts)]
	return raceQUIC(ctx, addresses, port, hint, tlsConfig, config)
}

// dialPath dials remote through a new swappable socket and its own
// transport. On failure everything is closed.
func dialPath(ctx context.Context, remote netip.AddrPort, hint netpath.Hint, tlsConfig *tls.Config, config *quic.Config) (*quicPath, error) {
	socket, err := netpath.ListenSwap(remote, hint)
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: socket}
	conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(remote), tlsConfig, config)
	if err != nil {
		_ = transport.Close()
		_ = socket.Close()
		return nil, err
	}
	return &quicPath{conn: conn, transport: transport, socket: socket}, nil
}

func raceQUIC(ctx context.Context, addresses []netip.Addr, port string, hint netpath.Hint, tlsConfig *tls.Config, config *quic.Config) (*quicPath, error) {
	type result struct {
		path *quicPath
		err  error
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, errors.New("invalid Hysteria server port")
	}
	attempts, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result)
	for index, address := range addresses {
		go func() {
			if index > 0 {
				timer := time.NewTimer(time.Duration(index) * addressAttemptDelay)
				defer timer.Stop()
				select {
				case <-attempts.Done():
					return
				case <-timer.C:
				}
			}
			path, err := dialPath(attempts, netip.AddrPortFrom(address.Unmap(), uint16(portNumber)), hint, tlsConfig.Clone(), config.Clone())
			select {
			case results <- result{path: path, err: err}:
			case <-attempts.Done():
				// Losers close connection, transport and socket.
				if path != nil {
					_ = path.close(noError)
				}
			}
		}()
	}
	var firstError error
	for range addresses {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case attempt := <-results:
			if attempt.err == nil {
				return attempt.path, nil
			}
			if firstError == nil {
				firstError = attempt.err
			}
		}
	}
	return nil, firstError
}
