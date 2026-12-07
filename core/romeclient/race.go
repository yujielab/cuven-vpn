package romeclient

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// The dial race (A1, ROME-CLIENT §6):
//   - The link's entrance addresses are tried in order, never raced: Russia's TSPU freezes a name after several
//     handshakes in a burst (DESIGN20 §4), and the spec says not to race them.
//   - On each address the first carrier (Config.Order, else Q) dials at once and the second after Solomon's head
//     start, max(300 ms, 3 × RTT) × U[0.75, 1.25], or at once when the first fails sooner. The first connection up
//     wins; the other is closed.
//   - A network that recently blocked QUIC (carrierMemory, keyed by Config.Network) dials T alone, and Q only if T
//     fails. QUIC is remembered blocked when T won while Q failed or had not connected; a Q connection clears it.
//   - 0-RTT goes on carrier Q only (T has none).

const (
	minHeadStart = 300 * time.Millisecond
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
	for _, host := range cfg.Link.Hosts {
		c, err := raceAddr(ctx, cfg, kinds, netip.AddrPortFrom(host, cfg.Link.Port), cache, early)
		if err == nil {
			return c, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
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

// headStart is how long the second carrier waits for the first: max(300 ms, 3 × the network's RTT) × U[0.75, 1.25].
func headStart(network string) time.Duration {
	base := max(minHeadStart, 3*carrierMemory.RTT(network))
	return time.Duration(float64(base) * (0.75 + rand.Float64()/2))
}

// leg is one carrier's dial outcome.
type leg struct {
	kind CarrierKind
	c    Carrier
	err  error
}

// raceAddr races kinds (one or two) to one address.
func raceAddr(ctx context.Context, cfg *Config, kinds []CarrierKind, addr netip.AddrPort, cache tls.ClientSessionCache,
	early *EarlyState) (Carrier, error) {
	now := cfg.now()
	if len(kinds) == 2 && kinds[0] == CarrierQ && carrierMemory.QUICBlocked(cfg.Network, now) {
		// QUIC was blocked here: T alone, Q only if T fails.
		c, err := dialOne(ctx, cfg, CarrierT, addr, cache, nil)
		if err == nil || ctx.Err() != nil {
			return c, err
		}
		c, qErr := dialOne(ctx, cfg, CarrierQ, addr, cache, early)
		if qErr == nil {
			remember(cfg, c, false)
			return c, nil
		}
		return nil, errors.Join(err, qErr)
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	legs := make(chan leg, len(kinds))
	pending := 0
	start := func(k CarrierKind) {
		pending++
		e := early
		if k != CarrierQ {
			e = nil
		}
		go func() {
			c, err := dialOne(raceCtx, cfg, k, addr, cache, e)
			legs <- leg{k, c, err}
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
	for pending > 0 || second != nil {
		select {
		case <-ctx.Done():
			abandon(legs, pending)
			return nil, ctx.Err()
		case <-second:
			startSecond()
		case l := <-legs:
			pending--
			if l.err != nil {
				errs = append(errs, l.err)
				qFailed = qFailed || l.kind == CarrierQ
				startSecond() // the first failed before its head start ran out
				continue
			}
			cancel() // the other leg stops dialing
			abandon(legs, pending)
			// T won while Q failed or was still dialing (it had the head start): QUIC is blocked here.
			remember(cfg, l.c, l.kind == CarrierT && (qFailed || pending > 0) && contains(kinds, CarrierQ))
			return l.c, nil
		}
	}
	return nil, errors.Join(errs...)
}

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
	now := cfg.now()
	switch {
	case quicBlocked:
		carrierMemory.SetQUICBlocked(cfg.Network, true, now)
	case c.Kind() == CarrierQ:
		carrierMemory.SetQUICBlocked(cfg.Network, false, now)
		if r, ok := c.(interface{ smoothedRTT() time.Duration }); ok {
			carrierMemory.SetRTT(cfg.Network, r.smoothedRTT())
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
func (c *Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// smoothedRTT is carrier Q's RTT estimate, for the next race's head start on this network.
func (q *qCarrier) smoothedRTT() time.Duration { return q.conn.ConnectionStats().SmoothedRTT }
