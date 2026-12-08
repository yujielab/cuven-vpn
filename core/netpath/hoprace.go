package netpath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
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
	race, err := c.StartHopRace(ctx, hint, targets, budget)
	if err != nil {
		return netip.AddrPort{}, err
	}
	select {
	case <-race.Validated():
	case <-race.Done():
	}
	return race.Switch(grace)
}

type hopRacer struct {
	target netip.AddrPort
	socket *pathConn
	path   *quic.Path
}

// HopRace is a running race of new paths (StartHopRace): the paths are being validated and nothing has moved yet.
// End it with Switch or Abandon, once.
type HopRace struct {
	c      *QUICConn
	racers []*hopRacer
	cancel context.CancelFunc
	stop   func() bool
	// validated closes when the first path validates, top when the most preferred one does, done when every probe
	// ended.
	validated, top, done chan struct{}

	mu      sync.Mutex
	best    int // the most preferred validated racer, or -1
	pending int
}

// StartHopRace opens a path to each target and starts validating them all (see HopRace). The connection keeps
// sending on its current path until Switch.
func (c *QUICConn) StartHopRace(ctx context.Context, hint Hint, targets []netip.AddrPort, budget time.Duration) (*HopRace, error) {
	var racers []*hopRacer
	c.hopped.Store(true)
	c.mu.Lock()
	if c.active == nil {
		c.mu.Unlock()
		return nil, net.ErrClosed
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
		racers = append(racers, &hopRacer{target: target, socket: socket, path: path})
	}
	c.mu.Unlock()
	if len(racers) == 0 {
		return nil, ErrMigrationUnsupported
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	r := &HopRace{c: c, racers: racers, cancel: cancel,
		validated: make(chan struct{}), top: make(chan struct{}), done: make(chan struct{}), best: -1, pending: len(racers)}
	r.stop = context.AfterFunc(c.Conn.Context(), cancel)
	for i, racer := range racers {
		go func() {
			err := racer.path.Probe(probeCtx)
			r.mu.Lock()
			if err == nil {
				if r.best < 0 {
					close(r.validated)
				}
				if r.best < 0 || i < r.best {
					r.best = i
				}
				if i == 0 {
					close(r.top)
				}
			}
			r.pending--
			if r.pending == 0 {
				close(r.done)
			}
			r.mu.Unlock()
		}()
	}
	return r, nil
}

// Validated closes when the first path validated; Done when every path validated or failed (the budget bounds it).
func (r *HopRace) Validated() <-chan struct{} { return r.validated }

// Done closes when every probe ended.
func (r *HopRace) Done() <-chan struct{} { return r.done }

// Switch moves the connection to the most preferred path that validated, waiting up to grace for the most preferred
// target of all when a lesser one validated first, and closes the other paths. With no validated path it fails and
// the connection stays where it was.
func (r *HopRace) Switch(grace time.Duration) (netip.AddrPort, error) {
	r.mu.Lock()
	best, pending := r.best, r.pending
	r.mu.Unlock()
	if best > 0 && pending > 0 && grace > 0 {
		timer := time.NewTimer(grace)
		select {
		case <-r.top:
		case <-r.done:
		case <-timer.C:
		}
		timer.Stop()
		r.mu.Lock()
		best = r.best
		r.mu.Unlock()
	}
	r.cancel()
	r.stop()
	c := r.c
	var err error
	if best < 0 {
		err = errors.New("no new path validated")
	} else if err = r.racers[best].path.Switch(); err != nil {
		best = -1
	}
	for i, racer := range r.racers {
		if i != best {
			_ = racer.path.Close()
			c.retire(racer.socket)
		}
	}
	if best < 0 {
		if c.Conn.Context().Err() != nil {
			return netip.AddrPort{}, net.ErrClosed
		}
		return netip.AddrPort{}, err
	}
	won := r.racers[best]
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

// Abandon ends the race without moving the connection: every racer's path is closed.
func (r *HopRace) Abandon() {
	r.cancel()
	r.stop()
	for _, racer := range r.racers {
		_ = racer.path.Close()
		r.c.retire(racer.socket)
	}
}

// Remote returns the address and port the connection was dialed to.
func (c *QUICConn) Remote() netip.AddrPort { return c.remote }

// Armed reports whether a send is outstanding: the watchdog is counting towards a stall.
func (w *Watchdog) Armed() bool { return w.pending() }
