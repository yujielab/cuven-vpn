package netpath

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Warm standby path (R18 robustness, handover; prototype, used only when a caller calls Prepare).
//
// Migrate validates the new path first (PATH_CHALLENGE, PATH_RESPONSE: one round trip there) and the relay then
// validates it from its side before it sends there (a second round trip). Prepare does both ahead of time on a
// second physical path while the first still carries the connection: it opens a socket on hint's interface, adds
// it to the connection as a path and probes it; the relay answers and validates the address the probe came from.
// A later Migrate onto the same interface, within Fresh of the last successful probe, switches at once: the first
// packet on the new path already moves the relay (RFC 9000 §9.3: a non-probing packet on a validated path).
//
// Wire: the probe is a padded 1-RTT packet with a connection ID of its own and its answer, on a 4-tuple that never
// saw a handshake, exactly what a migration's probe is today, only earlier and with no data after it until the
// switch. Each Prepare costs two datagrams each way on the standby interface.

// StandbyFresh is how long a validated standby path may be switched to without a new probe: shorter than the UDP
// binding timeouts of carrier NATs (30 s and up) and than the relay keeps an idle validated path under pressure.
const StandbyFresh = 20 * time.Second

// warmSwitches counts migrations that used a prepared path.
var warmSwitches atomic.Uint64

// WarmSwitches is the number of migrations that switched to a prepared standby path without probing.
func WarmSwitches() uint64 { return warmSwitches.Load() }

type standbyPath struct {
	socket      *pathConn
	path        *quic.Path
	hint        Hint
	target      netip.AddrPort
	validatedAt time.Time
}

// Prepare validates a standby path on hint's interface, or validates the existing one again. The connection keeps
// using its current path. It returns ErrMigrationUnsupported when no further path can be opened.
func (c *QUICConn) Prepare(ctx context.Context, hint Hint) error {
	target := c.Target()
	if !hint.Supports(target.Addr()) {
		return ErrMigrationUnsupported
	}
	c.mu.Lock()
	sb := c.standby
	if sb != nil && (!sb.hint.SameInterface(hint) || sb.target != target) {
		c.mu.Unlock()
		c.DropStandby()
		c.mu.Lock()
		sb = nil
	}
	if sb == nil {
		if c.openSocketsLocked() >= MaxPaths || len(c.sockets) >= maxRetained || c.active == nil {
			c.mu.Unlock()
			return ErrMigrationUnsupported
		}
		socket, err := listenPath(target, hint)
		if err != nil {
			c.mu.Unlock()
			return ErrMigrationUnsupported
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
		c.transports = append(c.transports, transport)
		c.sockets = append(c.sockets, socket)
		sb = &standbyPath{socket: socket, path: path, hint: hint, target: target}
		c.standby = sb
	}
	c.mu.Unlock()

	stats := c.Conn.ConnectionStats()
	timeout := min(max(4*stats.SmoothedRTT, time.Second), 3*time.Second)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	stop := context.AfterFunc(c.Conn.Context(), cancel)
	err := sb.path.Probe(probeCtx)
	stop()
	cancel()
	if err != nil {
		if c.Conn.Context().Err() != nil {
			return errors.New("connection closed")
		}
		return errors.New("validate the standby path")
	}
	c.mu.Lock()
	if c.standby == sb {
		sb.validatedAt = time.Now()
	}
	c.mu.Unlock()
	return nil
}

// Prepared reports the age of the standby path's last validation on hint's interface.
func (c *QUICConn) Prepared(hint Hint) (age time.Duration, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sb := c.standby
	if sb == nil || sb.validatedAt.IsZero() || !sb.hint.SameInterface(hint) {
		return 0, false
	}
	return time.Since(sb.validatedAt), true
}

// DropStandby abandons the standby path, if any.
func (c *QUICConn) DropStandby() {
	c.mu.Lock()
	sb := c.standby
	c.standby = nil
	c.mu.Unlock()
	if sb != nil {
		_ = sb.path.Close()
		c.retire(sb.socket)
	}
}

// switchPrepared moves the connection to the standby path without probing, when one was validated on hint's
// interface for target within StandbyFresh. It reports whether it did.
func (c *QUICConn) switchPrepared(hint Hint, target netip.AddrPort) bool {
	c.mu.Lock()
	sb := c.standby
	if sb == nil || !sb.hint.SameInterface(hint) || sb.target != target || sb.validatedAt.IsZero() ||
		time.Since(sb.validatedAt) > StandbyFresh || c.active == nil {
		c.mu.Unlock()
		return false
	}
	if err := sb.path.Switch(); err != nil {
		c.mu.Unlock()
		return false
	}
	old := c.active
	c.active = sb.socket
	c.standby = nil
	sb.socket.setWriteErrorHandler(c.onWrite)
	c.mu.Unlock()
	if old != nil {
		c.retire(old)
	}
	warmSwitches.Add(1)
	return true
}
