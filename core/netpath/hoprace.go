package netpath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

// HopRace (R18 robustness, sub-track ipblock; 实验性, off unless the caller asks): when the active path went silent,
// probe a new path to every target at once and switch to the first that validates. It is Migrate and Hop run side
// by side: a target equal to the dialed remote is a fresh socket to the same address and port (Migrate), any other
// one is a hop (another port, or another address of the same relay). targets are in order of preference: once one
// validates, a more preferred one still gets grace to validate too. The losers' paths are closed.
//
// The relay's QUIC stack follows at most three new paths of a connection at a time and forgets one only after 5 s
// without a packet, so pass at most three targets; probes to a blocked target never reach it and take no slot.
//
// It returns the target the connection now sends to. When no path validates within budget the connection stays on
// its current path and the error says so. A connection that raced counts as hopped: its retired sockets are
// released (release.go), so the racers do not use up MaxPaths.
func (c *QUICConn) HopRace(ctx context.Context, hint Hint, targets []netip.AddrPort, budget, grace time.Duration) (netip.AddrPort, error) {
	type racer struct {
		target    netip.AddrPort
		socket    *pathConn
		path      *quic.Path
		validated bool
	}
	var racers []*racer
	c.hopped.Store(true)
	c.mu.Lock()
	if c.active == nil {
		c.mu.Unlock()
		return netip.AddrPort{}, net.ErrClosed
	}
	for _, target := range targets {
		target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
		if !target.IsValid() || target.Port() == 0 || target.Addr().Is4() != c.remote.Addr().Is4() || !hint.Supports(target.Addr()) {
			continue
		}
		// One socket stays free for a later Migrate.
		if c.openSocketsLocked() >= MaxPaths-1 || len(c.sockets) >= maxRetained {
			break
		}
		socket, err := listenPath(target, hint)
		if err != nil {
			continue
		}
		if target != c.remote {
			socket.raw = hopRaw{rawSocket: socket.raw, remote: c.remote, target: target}
		}
		transport := &quic.Transport{Conn: socket, ConnectionIDLength: connectionIDLength}
		path, err := c.Conn.AddPath(transport)
		if err != nil {
			_ = transport.Close()
			_ = socket.Close()
			continue
		}
		c.transports = append(c.transports, transport)
		c.sockets = append(c.sockets, socket)
		racers = append(racers, &racer{target: target, socket: socket, path: path})
	}
	c.mu.Unlock()
	if len(racers) == 0 {
		return netip.AddrPort{}, ErrMigrationUnsupported
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	stop := context.AfterFunc(c.Conn.Context(), cancel)
	defer stop()
	results := make(chan int, len(racers))
	for i, r := range racers {
		go func() {
			if r.path.Probe(probeCtx) == nil {
				results <- i
			} else {
				results <- -1 - i
			}
		}()
	}
	best, pending := -1, len(racers)
	var graceC <-chan time.Time
	for pending > 0 && best != 0 {
		select {
		case i := <-results:
			pending--
			if i < 0 {
				continue
			}
			racers[i].validated = true
			if best < 0 || i < best {
				best = i
			}
			if graceC == nil {
				timer := time.NewTimer(grace)
				defer timer.Stop()
				graceC = timer.C
			}
		case <-graceC:
			pending = 0
		}
	}
	cancel()
	var err error
	if best < 0 {
		err = errors.New("no new path validated")
	} else if err = racers[best].path.Switch(); err != nil {
		best = -1
	}
	for i, r := range racers {
		if i != best {
			_ = r.path.Close()
			c.retire(r.socket)
		}
	}
	if best < 0 {
		if c.Conn.Context().Err() != nil {
			return netip.AddrPort{}, net.ErrClosed
		}
		return netip.AddrPort{}, err
	}
	won := racers[best]
	c.mu.Lock()
	old := c.active
	c.active, c.target = won.socket, won.target
	won.socket.setWriteErrorHandler(c.onWrite)
	c.mu.Unlock()
	if old != nil {
		c.retire(old)
	}
	return won.target, nil
}

// Remote returns the address and port the connection was dialed to.
func (c *QUICConn) Remote() netip.AddrPort { return c.remote }

// Armed reports whether a send is outstanding: the watchdog is counting towards a stall.
func (w *Watchdog) Armed() bool { return w.pending() }
