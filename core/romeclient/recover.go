package romeclient

import (
	"context"
	"errors"
	"math/rand/v2"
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
//   - probe-heard (built in, R21): carrier Q's connections answer the first packet heard from the server while
//     their probe timeouts run with one probe at once (quic-go patch 58), instead of at the backed-off timer. The
//     timer itself is quic-go's: a path that is silent both ways is probed at quic-go's times and in its number.
//     The relay's side has the same name. (recover-probe, a probe every 200 ms into an outage, was held for that
//     fixed series and is removed.)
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
	expProbeHeard = "probe-heard"

	expKeep   = "recover-keep"
	expFresh  = "recover-fresh"
	expRetry  = "recover-retry"
	expRedial = "recover-redial"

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

// pingGap is the wait between two ROME_PINGs while flows are active: uniform over 0.5 to 1.5 s, 1 s on average
// (it was exactly 1 s: a fixed beat on an otherwise silent path).
func pingGap() time.Duration {
	return 500*time.Millisecond + time.Duration(rand.Int64N(int64(time.Second)))
}

// pinger says when the next ROME_PING is due. Gaps are counted from the last due time, not from the tick that
// noticed it, so the coarse ticks that poll it do not stretch the average.
//
// A ping that got no answer is followed sooner: with gaps of up to 1.5 s (1.75 s on a 250 ms tick) and deadAfter
// at 3 s, one PING or PONG lost on a slow path (a 600 ms round trip) would leave no time for the next one's answer
// and the path would be declared dead. While nothing has arrived since the last ping, the next goes after
// 0.5 to 1 s, whatever gap was drawn.
type pinger struct {
	next  time.Time
	gap   func() time.Duration // a test's draws; nil: pingGap
	sent  time.Time            // the last ping
	retry time.Duration        // how long that ping may stay unanswered before the next goes
}

func (p *pinger) draw() time.Duration {
	if p.gap != nil {
		return p.gap()
	}
	return pingGap()
}

// due reports whether a ping goes now; heard is when the server's last capsule arrived.
func (p *pinger) due(now, heard time.Time) bool {
	if p.next.IsZero() || now.Sub(p.next) > 2*time.Second { // the first, or after a pause: count from now
		p.next, p.sent = now.Add(p.draw()), time.Time{}
		return false
	}
	if !p.sent.IsZero() && !heard.After(p.sent) && now.Sub(p.sent) >= p.retry && now.Before(p.next) {
		p.next = now // unanswered: do not wait out the gap
	}
	if now.Before(p.next) {
		return false
	}
	p.next = p.next.Add(p.draw())
	p.sent, p.retry = now, 500*time.Millisecond+time.Duration(rand.Int64N(int64(500*time.Millisecond)))
	return true
}

// life is when the server last answered on a: the last capsule on the session's stream (a PONG, a flow
// acknowledgement), read as it arrives. Nothing else counts. A QUIC packet alone does not: an ACK-only packet can
// answer a probe from a server that has lost the session, or acknowledge late something sent before the outage.
// A flow's bytes do not either: what the device reads now can have arrived before the outage and waited in the
// stream's buffer for a slow reader, so counting them stood the standby down on a dead path, over and over.
func (a *attachment) life() time.Time { return time.Unix(0, a.pong.Load()) }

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
	since := s.cfg.Now()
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
	var pings pinger
	// A ping at once: the stand-down needs the server's answer on the session's stream, and the next due ping can
	// be a second and a half away.
	pingID++
	a.post(rome.AppendPing(nil, rome.CapsulePing, 1<<32|pingID, randomPadding(16)))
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
			if !stood && a.life().After(since) && gate.standDown() {
				// The path is back on the connection the session has: keep it, drop the other.
				stood = true
				a.pong.Store(s.cfg.Now().UnixNano())
				cancel()
			}
			if ticks%uint64(tick/standbyTick) == 0 {
				s.sendAcks(a)
			}
			if pings.due(s.cfg.Now(), a.life()) {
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
func (s *Session) proveQUIC() { s.proveQUICOn(s.quicGen()) }

// quicGen is the path's generation: forgetQUIC starts a new one at every path change. A race carries the
// generation it started in (attachWith), and what it reports later about an earlier path's QUIC is ignored.
func (s *Session) quicGen() uint64 {
	s.qProofMu.Lock()
	defer s.qProofMu.Unlock()
	return s.qGen
}

// proveQUICOn is proveQUIC from a race that started in generation gen.
func (s *Session) proveQUICOn(gen uint64) {
	s.qProofMu.Lock()
	defer s.qProofMu.Unlock()
	if gen != s.qGen {
		return // the path changed since: that network's QUIC proves nothing about this one's
	}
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
	s.qTriedLeft.Store(0)
	s.qProofMu.Lock()
	s.qGen++
	s.qProof = make(chan struct{})
	s.qProofMu.Unlock()
	s.dropSpare()
}

// cold-keep-q (built in, R21; needs cold-return-q): the carrier Q connection that lost a cold start's race to T
// but completed its handshake within the grace is kept instead of closed, and returnToQ moves the session onto it
// at once: no second QUIC handshake and no wait for the first try. A kept connection that nothing adopts within
// spareHold is closed, as it used to be at once; so is one left when the path changes or the session ends.
const (
	expColdKeepQ = "cold-keep-q"
	spareHold    = 3 * time.Second
)

// spareQ is a kept carrier Q connection and the way to give its receive-window limit to the attachment that
// adopts it (race.go, windowRef).
type spareQ struct {
	c      Carrier
	rebind func(limit func() (uint64, bool))
	timer  *time.Timer
}

// spareKey is the context key under which attachWith finds the connection to adopt.
type spareKey struct{}

// keepQUIC is Config.keepQUIC: the session takes c unless the switches are off, it already holds one, or it ended.
func (s *Session) keepQUIC(c Carrier, rebind func(limit func() (uint64, bool))) bool {
	return s.keepQUICOn(s.quicGen(), c, rebind)
}

// keepQUICOn is keepQUIC from a race that started in generation gen: a connection made on an earlier path is not
// kept (the race closes it).
func (s *Session) keepQUICOn(gen uint64, c Carrier, rebind func(limit func() (uint64, bool))) bool {
	if !exp.On(expColdKeepQ) || !exp.On(expColdReturnQ) || s.ctx.Err() != nil {
		return false
	}
	if _, on := expMillis(expReturnQ, returnFirstDef, 100*time.Millisecond, time.Minute); !on {
		return false // nothing would adopt it
	}
	s.qProofMu.Lock()
	defer s.qProofMu.Unlock()
	if s.qSpare != nil || gen != s.qGen {
		return false
	}
	sp := &spareQ{c: c, rebind: rebind}
	sp.timer = time.AfterFunc(spareHold, func() {
		s.qProofMu.Lock()
		mine := s.qSpare == sp
		if mine {
			s.qSpare = nil
		}
		s.qProofMu.Unlock()
		if mine {
			_ = c.Close() // nothing adopted it: an idle connection is not held
		}
	})
	s.qSpare = sp
	return true
}

// takeSpare hands the kept connection to its adopter, if one is held and alive.
func (s *Session) takeSpare() *spareQ {
	s.qProofMu.Lock()
	sp := s.qSpare
	s.qSpare = nil
	s.qProofMu.Unlock()
	if sp == nil {
		return nil
	}
	sp.timer.Stop()
	select {
	case <-sp.c.Done():
		return nil
	default:
		return sp
	}
}

// dropSpare closes the kept connection, if any.
func (s *Session) dropSpare() {
	s.qProofMu.Lock()
	sp := s.qSpare
	s.qSpare = nil
	s.qProofMu.Unlock()
	if sp != nil {
		sp.timer.Stop()
		_ = sp.c.Close()
	}
}

// returnToQ starts recover-return-q's tries for a, an attachment on carrier T: ready closes when a Q attachment is
// waiting in s.returned. stop ends the tries and waits for them, so run sees every attachment they made.
//
// The tries need a reason to think QUIC works here: carrier Q carried the session on this network (qSeen), or,
// for a session that T won at its start, the losing Q connection completed its handshake within the race's grace
// (quicProof), or a 0-RTT flight on Q merely went unheard before T took over (qTried). The last is the weakest:
// the same silence marks the network as blocking QUIC, so it buys returnTries tries in all for the network (until
// the path changes), not for every T attachment. A network remembered as blocking QUIC, or whose Q dial failed or
// stayed silent through the grace, gives none of them: T stays, no tries.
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
		s.awaitTicket(ctx, a) // the ticket that names this session, so that the return resumes it
		if ctx.Err() != nil {
			return
		}
		if sp := s.takeSpare(); sp != nil && !s.canResume() {
			_ = sp.c.Close() // nothing to resume the session's flows with: the timed tries look again later
		} else if sp != nil {
			// The race's own Q connection (cold-keep-q): the session moves onto it now.
			trying.Store(true)
			next, err := s.attachSpare(ctx, sp)
			trying.Store(false)
			if err == nil && !s.movable(next) {
				s.discard(next)
			} else if err == nil {
				if ctx.Err() != nil {
					s.discard(next)
					return
				}
				s.mu.Lock()
				s.returned = next
				s.mu.Unlock()
				close(ch)
				return
			}
			// It died, or was refused: the timed tries dial as before.
		}
		wait := first
		// returnTries dials at doubling waits. A wait that ends with nothing to try (the session has flows and no
		// ticket to resume them with, so T keeps them) is not a try: the session is looked at again at the same
		// pace, at most every lastWait, for as long as T carries it, and returns once its flows have ended.
		lastWait := first << (returnTries - 1)
		for dials := 0; dials < returnTries; {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			wait = min(wait*2, lastWait)
			if !s.canResume() {
				continue
			}
			dials++
			if !s.qSeen.Load() && !proven(proof) && s.qTriedLeft.Add(-1) < 0 {
				// The only reason to try is an unheard 0-RTT flight (qTried), and that mark's tries are spent. An
				// unheard flight also marks the network as blocking QUIC, and on one that does block it every T
				// attachment would otherwise start returnTries more dials into the void.
				return
			}
			trying.Store(true)
			next, err := s.attachOnly(ctx, CarrierQ)
			trying.Store(false)
			if err != nil {
				continue
			}
			if !s.movable(next) {
				s.discard(next) // a new session on Q would reset the flows T carries
				continue
			}
			if ctx.Err() != nil { // supervise returned meanwhile: run attaches as usual
				s.discard(next)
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

// The return to Q moves a session whose carrier T works: it must not cost the session its flows. A Q attachment
// takes the session over only when the server resumed the session on it (its flows then resume, spec §8.2) or the
// session has nothing a new session would reset. Without a ticket nothing can be resumed (高安全模式 keeps none):
// a session with flows is then not even tried.

// awaitTicket waits, for a bounded time, until a ticket issued on a (the attachment the session is on) is in the
// store. The relay writes its ROME_TICKET in a flush of its own after the session's 200, so right after a is
// installed the store can still be empty, or hold only an older ticket: on a lossy path the capsule can be a
// retransmission late. A return that left before it would log in with the key (a new session: refused over
// flows, wasted without) or spend an old ticket. The wait is one remembered round trip and 200 ms, at most
// ticketWaitMax; a session that keeps no tickets does not wait.
func (s *Session) awaitTicket(ctx context.Context, a *attachment) {
	if _, none := s.tickets.(noTickets); none || a.ticketAt.Load() != 0 {
		return
	}
	rtt := carrierMemory.RTT(s.cfg.Network)
	if rtt <= 0 {
		rtt = ticketWaitRTT
	}
	deadline := time.NewTimer(min(rtt+200*time.Millisecond, ticketWaitMax))
	defer deadline.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for a.ticketAt.Load() == 0 {
		select {
		case <-poll.C:
		case <-deadline.C:
			return
		case <-ctx.Done():
			return
		case <-a.c.Done():
			return
		}
	}
}

const (
	ticketWaitRTT = 300 * time.Millisecond // the round trip assumed when the network's is not remembered
	ticketWaitMax = time.Second
)

// hasFlows reports whether the session carries flows (TCP, or UDP sent lately).
func (s *Session) hasFlows() bool {
	s.mu.Lock()
	n := len(s.flows)
	s.mu.Unlock()
	return n > 0 || s.active()
}

// canResume reports whether a return try is worth making: the session has no flows to lose, or a ticket to resume
// them with (taken and put back: the try takes it again).
func (s *Session) canResume() bool {
	if !s.hasFlows() {
		return true
	}
	t, _, ok := s.tickets.Take()
	if ok && t != nil {
		s.tickets.Put(*t)
	}
	return ok && t != nil
}

// movable reports whether next may take the session over from T.
func (s *Session) movable(next *attachment) bool { return next.resumed || !s.hasFlows() }

// provisionalKey marks, in attachWith's context, a return try's attachment: one that may be discarded.
type provisionalKey struct{}

// promote makes a provisional attachment the one whose tickets count, as attachWith does at once for every other
// attachment: a new ticket epoch, and what it was sent meanwhile goes to the store.
func (s *Session) promote(a *attachment) {
	s.ticketMu.Lock()
	defer s.ticketMu.Unlock()
	if !a.provisional {
		return
	}
	a.provisional = false
	s.ticketEpoch++
	a.ticketEpoch = s.ticketEpoch
	if a.heldSet != nil {
		s.tickets.Remember(*a.heldSet, a.c.ServerH3Settings())
	}
	for _, t := range a.heldTickets {
		s.tickets.Put(t)
		a.ticketAt.Store(s.cfg.Now().UnixNano())
	}
	a.heldTickets, a.heldSet = nil, nil
}

// discard drops a return try's attachment that will not take the session. One the server did not resume the
// session on is a session of its own: it is ended as Close ends one (the session stream's FIN, then the server's,
// at most closeGrace), so the server does not keep it for the resume grace, counted against the user's sessions.
// A resumed one is the session itself: it is only cut, and the session resumes elsewhere. Either way nothing it
// was sent is stored: its tickets name a session that is gone, or one a later attachment gets tickets for.
func (s *Session) discard(a *attachment) {
	if a.resumed {
		a.kill()
		return
	}
	crash.Go("romeclient.discard", func() {
		a.wmu.Lock()
		_ = a.ctrl.CloseWrite()
		a.wmu.Unlock()
		t := time.NewTimer(closeGrace)
		select {
		case <-a.dead:
		case <-a.c.Done():
		case <-t.C:
		}
		t.Stop()
		a.kill()
	})
}

// proven reports whether proof is closed.
func proven(proof <-chan struct{}) bool {
	select {
	case <-proof:
		return true
	default:
		return false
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

// attachSpare attaches the session on the kept connection sp, as attachOnly does on one it dials. A failed attach
// closes the connection (attachWith does).
func (s *Session) attachSpare(ctx context.Context, sp *spareQ) (*attachment, error) {
	ticket, _, _ := s.tickets.Take()
	ctx = context.WithValue(context.WithValue(ctx, spareKey{}, sp), provisionalKey{}, true)
	return s.attachWith(ctx, ticket, nil, false, CarrierQ, nil)
}

// attachOnly attaches the session on carrier kind alone, never in 0-RTT, with a ticket when one is kept (a spent
// one is dropped and the key used, as attach does). A refusal here does not end the session: the caller's
// attachment still carries it.
func (s *Session) attachOnly(ctx context.Context, kind CarrierKind) (*attachment, error) {
	ctx = context.WithValue(ctx, provisionalKey{}, true) // a return try: it takes no ticket epoch until installed
	ticket, _, _ := s.tickets.Take()
	a, err := s.attachWith(ctx, ticket, nil, false, kind, nil)
	if err != nil && ticket != nil && errors.Is(err, ErrRefused) {
		a, err = s.attachWith(ctx, nil, nil, false, kind, nil)
	}
	return a, err
}
