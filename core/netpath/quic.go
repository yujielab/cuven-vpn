package netpath

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// MaxPaths bounds the sockets one QUICConn opens, the first included.
const MaxPaths = 6

// connectionIDLength is used on every transport of a connection, so
// connection migration has connection IDs to rotate.
const connectionIDLength = 8

// QUICConn is a QUIC client connection that can move to a new socket with
// path validation (AddPath, Probe, Switch). Every transport it opened stays
// open until Close: closing a transport would close the connection.
type QUICConn struct {
	Conn *quic.Conn

	remote netip.AddrPort

	mu         sync.Mutex
	transports []*quic.Transport
	sockets    []*pathConn
	active     *pathConn
	onWrite    func()
	closeOnce  sync.Once
}

// simDial, set only in builds with the tag sim (quic_sim.go), dials over the Cuven Sim's in-memory path instead of
// a socket. It is nil in every other build.
var simDial func(ctx context.Context, remote netip.AddrPort, tlsConf *tls.Config, conf *quic.Config) (*QUICConn, error)

// DialQUIC opens a socket for hint and runs the QUIC handshake to remote.
func DialQUIC(ctx context.Context, remote netip.AddrPort, hint Hint, tlsConf *tls.Config, conf *quic.Config) (*QUICConn, error) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if simDial != nil {
		return simDial(ctx, remote, tlsConf, conf)
	}
	socket, err := listenPath(remote, hint)
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: connectionIDLength}
	conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(remote), tlsConf, conf)
	if err != nil {
		_ = transport.Close()
		_ = socket.Close()
		return nil, err
	}
	return &QUICConn{
		Conn:       conn,
		remote:     remote,
		transports: []*quic.Transport{transport},
		sockets:    []*pathConn{socket},
		active:     socket,
	}, nil
}

// Migrate moves the connection to a new socket on hint's interface after the
// server validated the path. It returns an error wrapping
// ErrMigrationUnsupported when the path cannot reach the server's family,
// when MaxPaths sockets are open or when the connection refuses a new path.
// When the probe fails the connection stays on its current path.
func (c *QUICConn) Migrate(ctx context.Context, hint Hint) error {
	if !hint.Supports(c.remote.Addr()) {
		return ErrMigrationUnsupported
	}
	c.mu.Lock()
	if len(c.sockets) >= MaxPaths || c.active == nil {
		c.mu.Unlock()
		return ErrMigrationUnsupported
	}
	socket, err := listenPath(c.remote, hint)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("%w: %w", ErrMigrationUnsupported, err)
	}
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: connectionIDLength}
	path, err := c.Conn.AddPath(transport)
	if err != nil {
		c.mu.Unlock()
		_ = transport.Close()
		_ = socket.Close()
		return ErrMigrationUnsupported
	}
	// The transport now carries the connection's IDs; it stays until Close.
	c.transports = append(c.transports, transport)
	c.sockets = append(c.sockets, socket)
	c.mu.Unlock()

	stats := c.Conn.ConnectionStats()
	timeout := min(max(4*stats.SmoothedRTT, time.Second), 3*time.Second)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	stop := context.AfterFunc(c.Conn.Context(), cancel)
	err = path.Probe(probeCtx)
	stop()
	cancel()
	if err == nil {
		err = path.Switch()
	}
	if err != nil {
		_ = path.Close()
		socket.retire()
		if c.Conn.Context().Err() != nil {
			return net.ErrClosed
		}
		return errors.New("validate the new path")
	}
	c.mu.Lock()
	old := c.active
	c.active = socket
	socket.setWriteErrorHandler(c.onWrite)
	c.mu.Unlock()
	if old != nil {
		old.retire()
	}
	return nil
}

// OnWriteError sets the function called when a write on the active path
// fails because the path is gone. It must not block.
func (c *QUICConn) OnWriteError(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onWrite = f
	if c.active != nil {
		c.active.setWriteErrorHandler(f)
	}
}

// Close closes the connection, then every transport, then every socket.
func (c *QUICConn) Close(code quic.ApplicationErrorCode, reason string) error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.CloseWithError(code, reason)
		c.mu.Lock()
		transports, sockets := c.transports, c.sockets
		c.active = nil
		c.mu.Unlock()
		for _, transport := range transports {
			_ = transport.Close()
		}
		for _, socket := range sockets {
			_ = socket.Close()
		}
	})
	return err
}

// paths returns the number of sockets open, for tests.
func (c *QUICConn) paths() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sockets)
}
