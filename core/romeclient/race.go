package romeclient

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The dial race (A1, ROME-CLIENT §6):
//   - The link's entrance addresses are tried in order, never raced: Russia's TSPU freezes a name after several
//     handshakes in a burst (DESIGN20 §4), and the spec says not to race them.
//   - On each address the first carrier (Config.Order, else Q) dials at once and the second after Solomon's head
//     start, max(300 ms, 3 × RTT) × U[0.75, 1.25], or at once when the first fails sooner. The first connection up
//     wins; the other is closed.
//   - A network that recently blocked QUIC (carrierMemory, keyed by Config.Network) dials T alone, and Q only if T
//     fails. QUIC is remembered blocked when Q failed, or had not connected within quicGrace after T won; a Q
//     connection clears it (a late one is closed).
//   - Each entrance address dials within its own budget (addressBudget).
//   - 0-RTT goes on carrier Q only (T has none).

const (
	minHeadStart = 300 * time.Millisecond
	// maxHeadStart caps the head start, so a slow remembered RTT does not delay T for long (R3).
	maxHeadStart = 2 * time.Second
	// minAddressBudget is the least one entrance address gets: one head start and a TCP and TLS handshake.
	minAddressBudget = 3 * time.Second
	// attemptTimeout bounds one carrier's dial to one address, so a silent address does not hold up the next.
	attemptTimeout = 10 * time.Second
)

// carrierMemory is the process's per-network race memory (blocked QUIC, RTT): the extension runs one engine.
var carrierMemory = &netpath.CarrierMemory{}

func init() { dialRace = raceDial }

// raceDial is the dialRace seam's implementation.
func raceDial(ctx context.Context, cfg *Config, cache tls.ClientSessionCache, early *EarlyState) (Carrier, error) {
	if len(cfg.Link.Hosts) == 0 {
		return nil, errors.New("romeclient: no entrance address")
	}
	kinds := carrierOrder(cfg)
	if len(kinds) == 0 {
		return nil, errors.New("romeclient: no carrier allowed by both the link and the profile")
	}
	var lastErr error
	tr := &raceTrace{start: time.Now()}
	for i, host := range cfg.Link.Hosts {
		budget := addressBudget(ctx, len(cfg.Link.Hosts)-i)
		c, err := raceAddr(ctx, cfg, kinds, netip.AddrPortFrom(host, cfg.Link.Port), budget, cache, early, tr)
		if err == nil {
			lastRace.Store(&RaceReport{Winner: c.Kind(), Up: time.Since(tr.start), TStarted: tr.tStarted,
				TStart: tr.tStart, Entrance: i, QUICSkipped: tr.quicSkipped})
			return c, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// addressBudget is one entrance address's share of the dial, left addresses to go (R3): the time left split evenly,
// at least minAddressBudget, at most attemptTimeout; attemptTimeout without a deadline. A silent first address can
// no longer spend the whole dial, so a later address gets a real attempt.
func addressBudget(ctx context.Context, left int) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return attemptTimeout
	}
	return min(attemptTimeout, max(minAddressBudget, time.Until(deadline)/time.Duration(max(left, 1))))
}

// carrierOrder is Config.Order (Q, T when empty) less the carriers the link does not allow, without repeats.
func carrierOrder(cfg *Config) []CarrierKind {
	order := cfg.Order
	if len(order) == 0 {
		order = []CarrierKind{CarrierQ, CarrierT}
	}
	allowed := cfg.Link.Carriers
	if allowed == 0 {
		allowed = rome.CarrierQUIC | rome.CarrierTCP
	}
	var kinds []CarrierKind
	seen := map[CarrierKind]bool{}
	for _, k := range order {
		ok := k == CarrierQ && allowed&rome.CarrierQUIC != 0 || k == CarrierT && allowed&rome.CarrierTCP != 0
		if ok && !seen[k] {
			seen[k] = true
			kinds = append(kinds, k)
		}
	}
	return kinds
}

// quicInitialPTO is quic-go's first probe timeout: an Initial that is lost is sent again this long after the first
// (an initial RTT of 100 ms: 100 + 4 × 50).
const quicInitialPTO = 300 * time.Millisecond

// headStart is how long the second carrier waits for the first: max(300 ms, 3 × the network's RTT) × U[0.75, 1.25],
// never less than one lost Initial takes to be repaired (quic-go's first probe timeout and one and a half of the
// network's remembered round trips: the resent Initial out, the server's flight back, the client's Finished out),
// at most maxHeadStart. Without that floor the head start could be 225 ms, and on a lossy path a QUIC handshake
// that lost a single datagram lost the race to TCP, which then carried the whole session.
func headStart(network string) time.Duration {
	rtt := carrierMemory.RTT(network)
	base := max(minHeadStart, 3*rtt)
	h := time.Duration(float64(base) * (0.75 + rand.Float64()/2))
	if exp.On(expColdReturnQ) {
		h = max(h, quicInitialPTO+rtt*3/2)
	}
	return min(maxHeadStart, h)
}

// leg is one carrier's dial outcome. rebind, on a carrier Q leg, points the connection's receive-window limit at
// another attachment's (windowRef): a connection the session keeps past its race is adopted by a later attachment.
type leg struct {
	kind   CarrierKind
	c      Carrier
	err    error
	rebind func(limit func() (uint64, bool))
}

// windowRef is a connection's receive-window limit that can be pointed at another attachment. QUIC keeps the
// limit's callback for the life of the connection, and the limit must be the one announced on that connection
// (resume.go, streamWindow): a kept connection starts with its dial's and is given its new attachment's when one
// adopts it.
type windowRef struct {
	fn atomic.Pointer[func() (uint64, bool)]
}

func (r *windowRef) limit() (uint64, bool) {
	if fn := r.fn.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return 0, false
}

func (r *windowRef) rebind(limit func() (uint64, bool)) { r.fn.Store(&limit) }

// raceAddr races kinds (one or two) to one address within budget.
func raceAddr(ctx context.Context, cfg *Config, kinds []CarrierKind, addr netip.AddrPort, budget time.Duration,
	cache tls.ClientSessionCache, early *EarlyState, tr *raceTrace) (Carrier, error) {
	now := cfg.now()
	if len(kinds) == 2 && kinds[0] == CarrierQ && carrierMemory.QUICBlocked(cfg.Network, now) {
		// QUIC was blocked here: T alone, Q only if T fails.
		bctx, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		tr.quicSkipped = true
		tr.startedT()
		c, err := dialOne(bctx, cfg, CarrierT, addr, cache, nil)
		if err == nil || bctx.Err() != nil {
			return c, err
		}
		c, qErr := dialOne(bctx, cfg, CarrierQ, addr, cache, early)
		if qErr == nil {
			remember(cfg, c, false)
			return c, nil
		}
		return nil, errors.Join(err, qErr)
	}

	// The legs dial under the address's budget. The caller's cancellation reaches them while the race runs; a Q leg
	// still dialing when T wins is detached from it and gets quicGrace to show whether QUIC works (settleQUIC).
	raceCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	detach := context.AfterFunc(ctx, cancel)
	handedOff := false
	defer func() {
		if !handedOff {
			detach()
			cancel()
		}
	}()
	legs := make(chan leg, len(kinds))
	pending := 0
	start := func(k CarrierKind) {
		if k == CarrierT {
			tr.startedT()
		}
		pending++
		e := early
		if k != CarrierQ {
			e = nil
		}
		legCfg, rebind := cfg, (func(func() (uint64, bool)))(nil)
		if k == CarrierQ && cfg.streamWindow != nil && cfg.keepQUIC != nil {
			// Carrier Q's own copy of the dial's settings, with a limit that a later attachment can take over.
			ref := &windowRef{}
			ref.rebind(cfg.streamWindow)
			own := *cfg
			own.streamWindow = ref.limit
			legCfg, rebind = &own, ref.rebind
		}
		go func() {
			c, err := dialOne(raceCtx, legCfg, k, addr, cache, e)
			legs <- leg{k, c, err, rebind}
		}()
	}
	start(kinds[0])
	var second <-chan time.Time
	if len(kinds) == 2 {
		timer := time.NewTimer(headStart(cfg.Network))
		defer timer.Stop()
		second = timer.C
	}
	startSecond := func() {
		if second != nil {
			second = nil
			start(kinds[1])
		}
	}
	var errs []error
	qFailed := false
	// An early (0-RTT) Q wins at once, before the server answered: its login goes in 0-RTT. The session falls back
	// to T when the server stays silent past T's head start (attachWith, fix-check D).
	for pending > 0 || second != nil {
		select {
		case <-raceCtx.Done():
			abandon(legs, pending)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, errors.Join(append(errs, raceCtx.Err())...)
		case <-second:
			startSecond()
		case l := <-legs:
			pending--
			if l.err != nil {
				errs = append(errs, l.err)
				qFailed = qFailed || l.kind == CarrierQ && !isCancel(l.err)
				startSecond() // the first failed before its head start ran out
				continue
			}
			if l.kind == CarrierT && pending > 0 && contains(kinds, CarrierQ) {
				// Q is still dialing: QUIC is judged by what it does within quicGrace (R3), not by losing.
				handedOff = true
				detach()
				go settleQUIC(cfg, carrierMemory, legs, pending, cancel)
				return l.c, nil
			}
			cancel()
			abandon(legs, pending)
			remember(cfg, l.c, l.kind == CarrierT && qFailed)
			return l.c, nil
		}
	}
	return nil, errors.Join(errs...)
}

// heardCarrier is an early carrier Q: Handshaking while its 0-RTT dial waits for the server, Heard once it answered.
type heardCarrier interface {
	Handshaking() bool
	Heard() <-chan struct{}
}

// settleEarly judges an early Q that lost the race by its handshake, then closes it: done clears the network's
// QUIC mark, a connection that dies first sets it. No timer: a slow path (a 0-RTT handshake over a 1.2 s RTT) is
// not a blocked one; the handshake's own idle timeout ends a silent one.
func settleEarly(cfg *Config, mem *netpath.CarrierMemory, c Carrier) {
	defer c.Close()
	select {
	case <-c.HandshakeComplete():
		rememberIn(mem, cfg, c, false)
		cfg.proveQUIC()
	case <-c.Done():
		mem.SetQUICBlocked(cfg.Network, true, cfg.now())
	}
}

// quicGrace is how long a Q dial still running when T won may take to show QUIC works before the network is
// remembered as blocking it.
const quicGrace = time.Second

// settleQUIC waits for the n legs still dialing after T won (Q's): a Q connection within quicGrace is closed and
// clears the network's mark; a Q failure, or no answer within quicGrace, marks QUIC blocked. A dial the caller's
// cancellation stopped proves nothing.
func settleQUIC(cfg *Config, mem *netpath.CarrierMemory, legs <-chan leg, n int, cancel context.CancelFunc) {
	grace := time.NewTimer(quicGrace)
	defer grace.Stop()
	blocked, decided := false, false
	for n > 0 {
		select {
		case l := <-legs:
			n--
			switch {
			case l.c != nil:
				if h, ok := l.c.(heardCarrier); ok && h.Handshaking() {
					// An early Q: its return proves nothing yet (review D), its handshake does.
					decided = true
					go settleEarly(cfg, mem, l.c)
					continue
				}
				if !decided {
					rememberIn(mem, cfg, l.c, false)
					decided = true
					// T carries the session, and QUIC works here: recover-return-q may go back, on this very
					// connection when the session keeps it (cold-keep-q), else on one it dials.
					if cfg.keepQUIC == nil || l.rebind == nil || !cfg.keepQUIC(l.c, l.rebind) {
						_ = l.c.Close()
					}
					cfg.proveQUIC()
				} else {
					_ = l.c.Close()
				}
			case !decided && !isCancel(l.err):
				blocked, decided = true, true
			}
		case <-grace.C:
			if !decided {
				blocked, decided = true, true
			}
			cancel()
		}
	}
	cancel()
	if blocked {
		mem.SetQUICBlocked(cfg.Network, true, cfg.now())
	}
}

// isCancel reports whether err is a dial stopped by its context rather than by the network.
func isCancel(err error) bool { return errors.Is(err, context.Canceled) }

// dialOne dials one carrier to addr within attemptTimeout.
func dialOne(ctx context.Context, cfg *Config, kind CarrierKind, addr netip.AddrPort, cache tls.ClientSessionCache,
	early *EarlyState) (Carrier, error) {
	dctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	return dialCarrier(dctx, cfg, kind, addr, cache, early)
}

// abandon closes the connections the n legs still dialing deliver.
func abandon(legs <-chan leg, n int) {
	if n == 0 {
		return
	}
	go func() {
		for range n {
			if l := <-legs; l.c != nil {
				_ = l.c.Close()
			}
		}
	}()
}

// remember records the race's outcome on the network: QUIC blocked (T won while Q failed), or cleared and the RTT
// kept when Q connected.
func remember(cfg *Config, c Carrier, quicBlocked bool) {
	rememberIn(carrierMemory, cfg, c, quicBlocked)
}

// rememberIn is remember into mem (settleQUIC keeps the memory it started with).
func rememberIn(mem *netpath.CarrierMemory, cfg *Config, c Carrier, quicBlocked bool) {
	if h, ok := c.(interface{ Handshaking() bool }); ok && !quicBlocked && c.Kind() == CarrierQ && h.Handshaking() {
		// A 0-RTT carrier Q returns once it has early keys, before the server answered (review D): QUIC is judged
		// by its handshake, not by the early return. Done clears the mark; a connection that dies before it sets it,
		// so the next attach starts with carrier T. No timer: a slow handshake is not a blocked one.
		go func() {
			select {
			case <-c.HandshakeComplete():
				rememberIn(mem, cfg, c, false)
			case <-c.Done():
				mem.SetQUICBlocked(cfg.Network, true, cfg.now())
			}
		}()
		return
	}
	now := cfg.now()
	switch {
	case quicBlocked:
		mem.SetQUICBlocked(cfg.Network, true, now)
	case c.Kind() == CarrierQ:
		mem.SetQUICBlocked(cfg.Network, false, now)
		if r, ok := c.(interface{ smoothedRTT() time.Duration }); ok {
			mem.SetRTT(cfg.Network, r.smoothedRTT())
		}
	}
}

func contains(kinds []CarrierKind, k CarrierKind) bool {
	for _, x := range kinds {
		if x == k {
			return true
		}
	}
	return false
}

// now is the session's clock.
// proveQUIC tells the session that a carrier Q connection completed its handshake on this network although
// carrier T won the race (recover.go, returnToQ).
func (c *Config) proveQUIC() {
	if c.quicProven != nil {
		c.quicProven()
	}
}

func (c *Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// smoothedRTT is carrier Q's RTT estimate, for the next race's head start on this network.
func (q *qCarrier) smoothedRTT() time.Duration { return q.conn.ConnectionStats().SmoothedRTT }

// RaceReport is one dial race's outcome, for labs and 诊断 (shape's Q/T race cell): never an address.
type RaceReport struct {
	Winner      CarrierKind
	Up          time.Duration // from the race's start to the winning connection
	TStarted    bool          // carrier T was dialed at all
	TStart      time.Duration // when T was first dialed, from the race's start
	Entrance    int           // index of the entrance address that connected
	QUICSkipped bool          // the network was remembered as blocking QUIC, so T went first
}

// lastRace is the process's latest successful race.
var lastRace atomic.Pointer[RaceReport]

// LastRace returns the latest successful dial race in this process, false before one.
func LastRace() (RaceReport, bool) {
	if r := lastRace.Load(); r != nil {
		return *r, true
	}
	return RaceReport{}, false
}

// QUICBlockedOn reports whether network is remembered now as blocking QUIC. A race's mark can follow its report by
// up to quicGrace (a Q still dialing when T won).
func QUICBlockedOn(network string) bool { return carrierMemory.QUICBlocked(network, time.Now()) }

// raceTrace collects one race's report; only the race's own goroutine touches it.
type raceTrace struct {
	start       time.Time
	tStarted    bool
	tStart      time.Duration
	quicSkipped bool
}

func (t *raceTrace) startedT() {
	if !t.tStarted {
		t.tStarted, t.tStart = true, time.Since(t.start)
	}
}
