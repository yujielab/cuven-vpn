package netpath

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Eager migration (R18 robustness, handover; prototype, DEFAULT OFF).
//
// Migrate waits for the new path's validation before it moves the connection: right while the old path may still
// work, a wasted round trip when it is gone. With the switch on, a Migrate whose active socket has already failed a
// write because its path is gone (the interface went away) moves the connection with the new path's first probe
// (quic-go's R18 handover patch, Path.SwitchWithFirstProbe) and returns at once; the probe finishes in the
// background. A relay with -eager-migration follows on the first packet (quic.Config.MigrateBeforeValidation); any
// other relay follows once it validated the path, as today, and nothing is lost by the client's early move.

var (
	eagerMigration atomic.Bool
	eagerSwitches  atomic.Uint64
	eagerUnproven  atomic.Uint64
)

// SetEagerMigration turns eager migration on or off (default off). Read at each Migrate.
func SetEagerMigration(on bool) { eagerMigration.Store(on) }

// EagerSwitches counts the migrations that moved with the first probe; EagerUnproven those among them whose probe
// was never answered (the new path did not work either).
func EagerSwitches() (moved, unproven uint64) { return eagerSwitches.Load(), eagerUnproven.Load() }

// eagerProbeTimeout bounds the background validation of a path the connection already moved to.
const eagerProbeTimeout = 3 * time.Second

// migrateEager moves the connection to a new socket on hint's interface with its first probe, when the switch is
// on and the active path is known to be gone. done is false when it did not apply (Migrate goes on as usual).
func (c *QUICConn) migrateEager(hint Hint, target netip.AddrPort) (done bool, err error) {
	if !eagerMigration.Load() {
		return false, nil
	}
	c.mu.Lock()
	if c.active == nil || !c.active.gone.Load() || c.openSocketsLocked() >= MaxPaths || len(c.sockets) >= maxRetained {
		c.mu.Unlock()
		return false, nil
	}
	socket, err := listenPath(target, hint)
	if err != nil {
		c.mu.Unlock()
		return false, nil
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
		return false, nil
	}
	c.transports = append(c.transports, transport)
	c.sockets = append(c.sockets, socket)
	old := c.active
	c.active, c.target = socket, target
	socket.setWriteErrorHandler(c.onWrite)
	c.mu.Unlock()

	path.SwitchWithFirstProbe()
	eagerSwitches.Add(1)
	go func() {
		ctx, cancel := context.WithTimeout(c.Conn.Context(), eagerProbeTimeout)
		defer cancel()
		if err := path.Probe(ctx); err != nil && c.Conn.Context().Err() == nil {
			eagerUnproven.Add(1)
		}
	}()
	if old != nil {
		c.retire(old)
	}
	return true, nil
}
