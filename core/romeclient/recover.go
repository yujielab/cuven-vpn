package romeclient

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// Recovery after an outage (R18 research prototypes; every one is off unless core/rome/exp names it):
//
//   - recover-probe[=ms]: carrier Q's connections keep probing a silent path every ms (200) for at most
//     probeWindow while the session has demand (a flow open, or UDP in the last second), instead of quic-go's
//     doubling interval, and answer the first packet heard with a probe at once (quic-go patch 37). The relay's
//     side is recover-probe-relay.
//   - recover-keep: a path that is silent for deadAfter does not detach the session. The connection stays the
//     session's while a second one is attached in the background with the usual backoff (never in 0-RTT: its
//     session request must not leave before the old connection had its chance); whichever answers first wins. A
//     packet on the old connection before the new one sent its session request stands the new one down.
//   - recover-fresh: a flow whose first request got no answer and whose resume the relay refuses with 410 (it
//     never saw the flow) is requested again as a new flow with the same ID and its kept uplink, instead of being
//     reset. The relay refuses a flow ID it has seen (spec §6.1), so nothing is ever sent to a destination twice.
//   - recover-retry[=ms]: while a flow waits, the wait before the next attach is at most ms (3000) for the first
//     retryWindow of a series, instead of doubling to 30 s.
//   - recover-redial[=ms]: carrier T's TCP connect is started again every ms (1000) while a flow waits, instead
//     of waiting on the kernel's doubling SYN timer; the first to connect is used, the others are closed.
//   - recover-return-q[=ms]: a session that an outage moved from carrier Q to T tries Q alone again after ms (1000),
//     then at doubling intervals, and moves back when Q attaches (returnToQ, below).
const (
	expProbe  = "recover-probe"
	expKeep   = "recover-keep"
	expFresh  = "recover-fresh"
	expRetry  = "recover-retry"
	expRedial = "recover-redial"

	probeCeilingDefault = 200 * time.Millisecond
	// probeWindow bounds the probing of one silent stretch: after it the interval doubles again.
	probeWindow = 15 * time.Second
	// retryCapDefault and retryWindow bound recover-retry: at most one attach per cap, for this long.
	retryCapDefault = 3 * time.Second
	retryWindow     = 30 * time.Second
	redialDefault   = time.Second
	// standbyTick is how often a kept connection is checked for a sign of life.
	standbyTick = 20 * time.Millisecond
)

// expMillis is an experiment's value in milliseconds (def without one, or with one out of [lo, hi]) and whether it
// is on.
func expMillis(name string, def, lo, hi time.Duration) (time.Duration, bool) {
	v, ok := exp.Value(name)
	if !ok {
		return 0, false
	}
	if n, err := strconv.Atoi(v); err == nil {
		if d := time.Duration(n) * time.Millisecond; d >= lo && d <= hi {
			return d, true
		}
	}
	return def, true
}

// probeCeiling is recover-probe's interval.
func probeCeiling() (time.Duration, bool) {
	return expMillis(expProbe, probeCeilingDefault, 50*time.Millisecond, 5*time.Second)
}

// demandCarrier is a carrier that probes a silent path only while told the session has demand (recover-probe).
type demandCarrier interface{ SetDemand(on bool) }

// heardCounter is a carrier that counts what it received from the server: packets on Q, bytes on T (recover-keep).
type heardCounter interface{ Received() uint64 }

// setDemand tells a's carrier whether the session has demand.
func (a *attachment) setDemand(on bool) {
	if d, ok := a.c.(demandCarrier); ok {
		d.SetDemand(on)
	}
}

func (a *attachment) received() uint64 {
	if h, ok := a.c.(heardCounter); ok {
		return h.Received()
	}
	return 0
}

// demand reports whether something waits for the session: a flow, recent UDP, or an open waiting for an attachment.
func (s *Session) demand() bool { return s.waiting.Load() > 0 || s.active() }

// retryCap is recover-retry's bound on the next attach wait d, in a series that began at since.
func (s *Session) retryCap(d time.Duration, since time.Time) time.Duration {
	limit, ok := expMillis(expRetry, retryCapDefault, 500*time.Millisecond, 30*time.Second)
	if !ok || d <= limit || s.cfg.Now().Sub(since) > retryWindow || !s.demand() {
		return d
	}
	return limit
}

// errStoodDown is a standby attach given up because the old connection answered first.
var errStoodDown = errors.New("romeclient: the kept connection answered first")

// standbyGate orders a standby attach's session request against the old connection's sign of life: the request
// leaves only if the old connection has not answered, and once it left the attach is not given up (the server may
// have moved the session to the new connection already).
type standbyGate struct {
	mu        sync.Mutex
	committed bool
	stood     bool
}

// commit is asked before the session request is sent; false: the old connection answered, send nothing.
func (g *standbyGate) commit() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stood {
		return false
	}
	g.committed = true
	return true
}

// standDown is asked when the old connection answered; false: the session request already left.
func (g *standbyGate) standDown() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.committed {
		return false
	}
	g.stood = true
	return true
}

// retry starts the next attempt after a failed one: nothing of it reached the server's session.
func (g *standbyGate) retry() {
	g.mu.Lock()
	g.committed = false
	g.mu.Unlock()
}

// keeps reports whether a silent path keeps a (recover-keep): its connection is still open.
func (s *Session) keeps(a *attachment) bool {
	if !exp.On(expKeep) || a.isDead() {
		return false
	}
	select {
	case <-a.c.Done():
		return false
	default:
		return true
	}
}

// standby is recover-keep's answer to a silent path: a stays the session's connection, used by its flows and by new
// ones, while a new connection is attached behind it with run's backoff. It returns a when a answered first (the
// new connection is dropped before its session request), the new attachment when that one won (installed, a
// killed), and false when the session ended.
func (s *Session) standby(a *attachment) (*attachment, bool) {
	gate := &standbyGate{}
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	type result struct {
		a   *attachment
		err error
	}
	done := make(chan result, 1)
	crash.Go("romeclient.standby", func() {
		bypass := s.takePathBypass()
		if a.proven(s.cfg.Now()) {
			s.resetBackoff()
		} else if !bypass && !s.backoffContext(ctx) {
			done <- result{nil, ctx.Err()}
			return
		}
		for {
			gate.retry()
			next, err := s.attach(ctx, false, gate)
			if err == nil || errors.Is(err, ErrRefused) || errors.Is(err, errStoodDown) || ctx.Err() != nil {
				done <- result{next, err}
				return
			}
			if !s.backoffContext(ctx) {
				done <- result{nil, ctx.Err()}
				return
			}
		}
	})
	since, heard := s.cfg.Now(), a.received()
	ticker := time.NewTicker(standbyTick)
	defer ticker.Stop()
	dead, gone := a.dead, a.c.Done()
	attached, stood := true, false
	detach := func() { // a died after all: the session waits for the new connection, as without recover-keep
		if attached {
			attached = false
			s.detach(a)
		}
	}
	var pingID, ticks uint64
	for {
		select {
		case r := <-done:
			if r.a != nil {
				if attached {
					s.mu.Lock()
					s.stats.Reconnections++
					s.mu.Unlock()
				}
				if !s.install(r.a) {
					a.kill()
					return nil, false
				}
				a.kill()
				return r.a, true
			}
			if s.ctx.Err() != nil {
				a.kill()
				return nil, false
			}
			if stood && attached {
				return a, true
			}
			if errors.Is(r.err, ErrRefused) {
				a.kill()
				s.end(r.err)
				return nil, false
			}
			// Stood down, and a died meanwhile: attach again, the usual way.
			a.kill()
			return nil, true
		case <-dead:
			dead = nil
			detach()
		case <-gone:
			gone = nil
			detach()
		case <-ticker.C:
			if !attached {
				continue
			}
			ticks++
			if !stood && (a.received() != heard || time.Unix(0, a.pong.Load()).After(since)) && gate.standDown() {
				// The path is back on the connection the session has: keep it, drop the other.
				stood = true
				a.pong.Store(s.cfg.Now().UnixNano())
				cancel()
			}
			if ticks%uint64(tick/standbyTick) == 0 {
				s.sendAcks(a)
				a.setDemand(s.demand())
			}
			if ticks%uint64(pingTicks*tick/standbyTick) == 0 {
				pingID++
				a.post(rome.AppendPing(nil, rome.CapsulePing, 1<<32|pingID, randomPadding(16)))
			}
		}
	}
}

// detach takes a from the session (it died): flows wait for the next attachment.
func (s *Session) detach(a *attachment) {
	s.mu.Lock()
	if s.att == a {
		s.att = nil
		s.stats.Carrier = 0
	}
	s.stats.Reconnections++
	s.mu.Unlock()
	s.udp.detach()
}

// backoffContext is backoff that also ends with ctx.
func (s *Session) backoffContext(ctx context.Context) bool {
	timer := time.NewTimer(s.nextBackoff())
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	case <-s.pathChanged:
		s.takePathBypass()
		return true
	}
}

// countConn counts the bytes read from a connection (recover-keep on carrier T).
type countConn struct {
	net.Conn
	n atomic.Uint64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.n.Add(uint64(n))
	}
	return n, err
}

// redialMax bounds one dial's connects (recover-redial).
const redialMax = 12

// dialTCP is carrier T's TCP connect. With recover-redial, while something waits for the session, the connect is
// started again every interval: the kernel retransmits a SYN after 1, 2, 4, 8 s, so a path that returns between two
// of them waits for the next. The first connection up is used and the others are closed: one more SYN per
// interval, at most redialMax connects in one dial, and still one TLS handshake.
func dialTCP(ctx context.Context, cfg *Config, d *net.Dialer, addr string) (net.Conn, error) {
	every, ok := expMillis(expRedial, redialDefault, 250*time.Millisecond, 10*time.Second)
	if !ok || cfg.demand == nil || !cfg.demand() {
		return d.DialContext(ctx, "tcp", addr)
	}
	// A connect gets at least four round trips of the network before the next replaces it.
	every = max(every, 4*carrierMemory.RTT(cfg.Network))
	type result struct {
		c   net.Conn
		err error
		n   int
	}
	results := make(chan result, redialMax)
	var stop context.CancelFunc
	start := func(n int) {
		var one context.Context
		one, stop = context.WithCancel(ctx)
		go func() {
			c, err := d.DialContext(one, "tcp", addr)
			results <- result{c, err, n}
		}()
	}
	start(1)
	started, ended := 1, 0
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case r := <-results:
			ended++
			if r.err == nil {
				stop()
				go func(left int) { // a connect that made it after all is closed
					for ; left > 0; left-- {
						if r := <-results; r.c != nil {
							_ = r.c.Close()
						}
					}
				}(started - ended)
				if r.n != started {
					stop = func() {}
				}
				return r.c, nil
			}
			if r.n == started && (started == redialMax || ctx.Err() != nil) {
				stop()
				return nil, r.err
			}
		case <-ticker.C:
			if started < redialMax && ctx.Err() == nil {
				stop() // one connect at a time: its SYN is not retransmitted beside the next one's
				started++
				start(started)
			}
		}
	}
}

// recover-return-q[=ms]: a session that carrier Q carried on this network and that an outage moved to carrier T
// (the race after the outage prefers whichever answers first, and remembers QUIC as blocked when Q lagged) tries Q
// alone again in the background: the first try ms (1000) after T was installed, then at doubling intervals, at most
// returnTries times. A Q connection that attaches resumes the session on itself (the server then ends T's with
// GOAWAY 3); a failed try leaves T in place. A path change forgets that Q worked. Cost: one QUIC handshake per try.
// cold-return-q (built in, R21): a session that carrier T won at its start goes back to Q as well, once QUIC is
// shown to work on the network (the race's losing Q completed its handshake within the grace, or a 0-RTT flight on
// Q merely went unheard), and the race's head start is never shorter than one lost Initial takes to repair
// (race.go, headStart). On a lossy path a QUIC handshake that lost a datagram or two used to hand the whole session
// to TCP. It needs recover-return-q. Cost: recover-return-q's, one QUIC handshake per try.
const expColdReturnQ = "cold-return-q"

const (
	expReturnQ     = "recover-return-q"
	returnFirstDef = time.Second
	returnTries    = 6
	// returnGrace is how long a try still attaching may finish once T died: the server ends T's connection with
	// GOAWAY 3 as soon as the try's session request arrives, which can be before its 200 reaches the client.
	returnGrace = 2 * time.Second
	// reconnectReturnQ is supervise's reason for a Q attachment that returnToQ made (internal, never an engine's).
	reconnectReturnQ ReconnectReason = -1
)

// noteCarrier records, at install, that carrier Q carried the session.
func (s *Session) noteCarrier(a *attachment) {
	if a.c.Kind() == CarrierQ {
		s.qSeen.Store(true)
	}
}

// proveQUIC is Config.quicProven: a carrier Q connection completed its handshake on this network although carrier
// T won the race (a cold start whose QUIC handshake lost a datagram or two).
func (s *Session) proveQUIC() {
	s.qProofMu.Lock()
	defer s.qProofMu.Unlock()
	select {
	case <-s.qProof:
	default:
		close(s.qProof)
	}
}

// quicProof closes once QUIC is shown to work on the current network.
func (s *Session) quicProof() <-chan struct{} {
	s.qProofMu.Lock()
	defer s.qProofMu.Unlock()
	return s.qProof
}

// forgetQUIC forgets, at a path change, everything the last network showed about QUIC.
func (s *Session) forgetQUIC() {
	s.qSeen.Store(false)
	s.qTried.Store(false)
	s.qProofMu.Lock()
	s.qProof = make(chan struct{})
	s.qProofMu.Unlock()
}

// returnToQ starts recover-return-q's tries for a, an attachment on carrier T: ready closes when a Q attachment is
// waiting in s.returned. stop ends the tries and waits for them, so run sees every attachment they made.
//
// The tries need a reason to think QUIC works here: carrier Q carried the session on this network (qSeen), or a
// 0-RTT flight on Q merely went unheard before T took over (qTried), or, for a session that T won at its start,
// the losing Q connection completed its handshake within the race's grace (quicProof). A network remembered as
// blocking QUIC, or whose Q dial failed or stayed silent through the grace, gives none of them: T stays, no tries.
func (s *Session) returnToQ(a *attachment) (ready <-chan struct{}, stop func()) {
	first, ok := expMillis(expReturnQ, returnFirstDef, 100*time.Millisecond, time.Minute)
	order := carrierOrder(&s.cfg)
	if !ok || a.c.Kind() != CarrierT || len(order) == 0 || order[0] != CarrierQ {
		return nil, func() {}
	}
	if !s.qSeen.Load() && !exp.On(expColdReturnQ) {
		return nil, func() {} // cold-return-q=off: only a session that Q carried goes back, as before R21
	}
	proof := s.quicProof()
	ctx, cancel := context.WithCancel(s.ctx)
	ch, exited := make(chan struct{}), make(chan struct{})
	var trying atomic.Bool
	crash.Go("romeclient.returnToQ", func() {
		defer close(exited)
		if !s.qSeen.Load() && !s.qTried.Load() {
			// T won this session's race: wait for the losing Q's verdict (race.go, settleQUIC), which comes within
			// quicGrace when QUIC works and never when it does not.
			select {
			case <-proof:
			case <-ctx.Done():
				return
			}
		}
		wait := first
		for range returnTries {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			wait *= 2
			trying.Store(true)
			next, err := s.attachOnly(ctx, CarrierQ)
			trying.Store(false)
			if err != nil {
				continue
			}
			if ctx.Err() != nil { // supervise returned meanwhile: run attaches as usual
				next.kill()
				return
			}
			s.mu.Lock()
			s.returned = next
			s.mu.Unlock()
			close(ch)
			return
		}
	})
	return ch, func() {
		gone := a.isDead()
		select {
		case <-a.c.Done():
			gone = true
		default:
		}
		if gone && trying.Load() {
			t := time.NewTimer(returnGrace)
			select {
			case <-exited:
			case <-t.C:
			}
			t.Stop()
		}
		cancel()
		<-exited
	}
}

// takeReturned is the Q attachment returnToQ left for run, if any.
func (s *Session) takeReturned() *attachment {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.returned
	s.returned = nil
	return a
}

// attachOnly attaches the session on carrier kind alone, never in 0-RTT, with a ticket when one is kept (a spent
// one is dropped and the key used, as attach does). A refusal here does not end the session: the caller's
// attachment still carries it.
func (s *Session) attachOnly(ctx context.Context, kind CarrierKind) (*attachment, error) {
	ticket, _, _ := s.tickets.Take()
	a, err := s.attachWith(ctx, ticket, nil, false, kind, nil)
	if err != nil && ticket != nil && errors.Is(err, ErrRefused) {
		a, err = s.attachWith(ctx, nil, nil, false, kind, nil)
	}
	return a, err
}
