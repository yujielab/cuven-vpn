package netpath

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// MaxPaths bounds the sockets one QUICConn opens, the first included. Without
// a hop every socket stays open until Close and counts; once the connection
// hopped (D15-I8, 实验性) retired sockets are released after releaseLinger
// and only open ones count (release.go).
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
	// target is where the active path sends (guarded by mu).
	target netip.AddrPort

	mu         sync.Mutex
	transports []*quic.Transport
	sockets    []*pathConn
	active     *pathConn
	onWrite    func()
	closeOnce  sync.Once
	// standby is the path Prepare validated ahead of a migration (warm.go); its socket is in sockets.
	standby *standbyPath
	// hopped is set by the first Hop (D15-I8, 实验性). Only then are retired
	// sockets released (release.go); a connection that never hops keeps
	// stage 11's behaviour: retired sockets stay open until Close and every
	// socket counts towards MaxPaths.
	hopped atomic.Bool
}

// simDial, set only in builds with the tag sim (quic_sim.go), dials over the Cuven Sim's in-memory path instead of
// a socket. It is nil in every other build.
var simDial func(ctx context.Context, remote netip.AddrPort, tlsConf *tls.Config, conf *quic.Config) (*QUICConn, error)

// DialQUIC opens a socket for hint and runs the QUIC handshake to remote.
func DialQUIC(ctx context.Context, remote netip.AddrPort, hint Hint, tlsConf *tls.Config, conf *quic.Config) (*QUICConn, error) {
	return dialQUIC(ctx, remote, hint, tlsConf, conf, false, false)
}

// DialQUICJunk is DialQUIC (DialQUICEarly when early) that first sends one datagram of random bytes from the new
// socket to remote (hs, owner plan A7, 实验性): an on-path parser that keys on a flow's first packet sees no QUIC
// Initial there. The datagram is JunkMaxSize bytes or fewer in the short-header form, so a QUIC server drops it
// without a stateless reset or a Version Negotiation packet. Browsers never send one: callers keep it off by default.
func DialQUICJunk(ctx context.Context, remote netip.AddrPort, hint Hint, tlsConf *tls.Config, conf *quic.Config, early bool) (*QUICConn, error) {
	return dialQUIC(ctx, remote, hint, tlsConf, conf, early, true)
}

// JunkMaxSize bounds DialQUICJunk's datagram: at most quic-go's smallest stateless-reset trigger (42 bytes).
const JunkMaxSize = 42

// junkDatagram returns 16 to JunkMaxSize random bytes whose first bit is clear (a short header form).
func junkDatagram() []byte {
	var n [1]byte
	_, _ = rand.Read(n[:])
	b := make([]byte, 16+int(n[0])%(JunkMaxSize-16+1))
	_, _ = rand.Read(b)
	b[0] &^= 0x80
	return b
}

// DialQUICEarly is DialQUIC with 0-RTT (quic-go's DialEarly, hs's REL-1b): with a resumable ticket that allows early
// data it returns as soon as the 0-RTT keys exist, before the handshake completes, and the caller must check
// Conn.ConnectionState().Offered0RTT and handle quic.Err0RTTRejected. Without such a ticket it is DialQUIC. The Cuven
// Sim's path has no 0-RTT: there it is DialQUIC.
func DialQUICEarly(ctx context.Context, remote netip.AddrPort, hint Hint, tlsConf *tls.Config, conf *quic.Config) (*QUICConn, error) {
	return dialQUIC(ctx, remote, hint, tlsConf, conf, true, false)
}

func dialQUIC(ctx context.Context, remote netip.AddrPort, hint Hint, tlsConf *tls.Config, conf *quic.Config, early, junk bool) (*QUICConn, error) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if simDial != nil {
		return simDial(ctx, remote, tlsConf, conf)
	}
	socket, err := listenPath(remote, hint)
	if err != nil {
		return nil, err
	}
	if junk { // A7: a lost junk datagram changes nothing, so its error is ignored.
		_, _ = socket.WriteTo(junkDatagram(), net.UDPAddrFromAddrPort(remote))
	}
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: connectionIDLength}
	dial := transport.Dial
	if early {
		dial = transport.DialEarly
	}
	conn, err := dial(ctx, net.UDPAddrFromAddrPort(remote), tlsConf, conf)
	if err != nil {
		_ = transport.Close()
		_ = socket.Close()
		return nil, err
	}
	return &QUICConn{
		Conn:       conn,
		remote:     remote,
		target:     remote,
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
//
// A connection on a hop stays on that hop; when hint's path cannot reach the
// hop's family it returns to the dialed remote.
func (c *QUICConn) Migrate(ctx context.Context, hint Hint) error {
	target := c.Target()
	if !hint.Supports(target.Addr()) {
		target = c.remote
	}
	return c.migrate(ctx, hint, target)
}

// Hop moves the connection, like Migrate, to a new socket whose packets go to
// target, a hop address or port of the relay (DESIGN15 I8), instead of the
// remote it was dialed to; a target equal to that remote returns to it. The
// new path has fresh connection IDs. When the probe fails the connection stays
// on its current path.
func (c *QUICConn) Hop(ctx context.Context, hint Hint, target netip.AddrPort) error {
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	// The hop must share the dialed remote's family: quic-go chooses socket
	// options (ECN) by the remote it knows.
	if !target.IsValid() || target.Port() == 0 || target.Addr().Is4() != c.remote.Addr().Is4() {
		return ErrMigrationUnsupported
	}
	c.hopped.Store(true)
	return c.migrate(ctx, hint, target)
}

// Target returns where the active path sends: the dialed remote, or a hop.
func (c *QUICConn) Target() netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.target
}

func (c *QUICConn) migrate(ctx context.Context, hint Hint, target netip.AddrPort) error {
	if !hint.Supports(target.Addr()) {
		return ErrMigrationUnsupported
	}
	if c.switchPrepared(hint, target) { // warm.go: a standby path validated ahead of time
		return nil
	}
	if done, err := c.migrateEager(hint, target); done { // eager.go: the old path is gone (off by default)
		return err
	}
	c.mu.Lock()
	if c.openSocketsLocked() >= MaxPaths || len(c.sockets) >= maxRetained || c.active == nil {
		c.mu.Unlock()
		return ErrMigrationUnsupported
	}
	socket, err := listenPath(target, hint)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("%w: %w", ErrMigrationUnsupported, err)
	}
	if target != c.remote {
		socket.raw = hopRaw{rawSocket: socket.raw, remote: c.remote, target: target}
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
		c.retire(socket)
		if c.Conn.Context().Err() != nil {
			return net.ErrClosed
		}
		return errors.New("validate the new path")
	}
	c.mu.Lock()
	old := c.active
	c.active, c.target = socket, target
	socket.setWriteErrorHandler(c.onWrite)
	c.mu.Unlock()
	if old != nil {
		c.retire(old)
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

// retire retires a socket that no longer sends: released after releaseLinger
// once the connection hopped, else kept open until Close as in stage 11.
func (c *QUICConn) retire(socket *pathConn) {
	if c.hopped.Load() {
		retireLater(socket)
		return
	}
	socket.retire()
}

// Close closes the connection, then every transport, then every socket. Once
// the connection hopped the sockets close first: a released socket's reads
// wait for its Close, and a transport waits for its reads.
func (c *QUICConn) Close(code quic.ApplicationErrorCode, reason string) error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.CloseWithError(code, reason)
		c.mu.Lock()
		transports, sockets := c.transports, c.sockets
		c.active = nil
		c.mu.Unlock()
		if c.hopped.Load() {
			for _, socket := range sockets {
				_ = socket.Close()
			}
		}
		for _, transport := range transports {
			_ = transport.Close()
		}
		for _, socket := range sockets {
			_ = socket.Close()
		}
	})
	return err
}

// openSocketsLocked returns the sockets whose OS socket is still open: every
// socket, unless the connection hopped. The caller holds mu.
func (c *QUICConn) openSocketsLocked() int {
	n := 0
	for _, socket := range c.sockets {
		if !socket.released.Load() {
			n++
		}
	}
	return n
}

// paths returns the number of sockets open, for tests.
func (c *QUICConn) paths() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.openSocketsLocked()
}
