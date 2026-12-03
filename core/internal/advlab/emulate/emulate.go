//go:build advlab

// Package emulate is the Adversary Lab's one impairment library (ROADMAP16 decision 22): Cuven Sim, the path
// simulator, the perf harness and the hop and throttle emulators all use it, so their paths behave alike.
//
// A Link is one direction of a path. Process decides, for a packet entering at a given time, whether it is dropped
// (and why) or when it arrives. It reads no clock and starts no timer, so it runs on virtual time (testing/synctest,
// Sim) as well as real time (PacketConn). Every random choice comes from the link's seed: one seed, one outcome.
//
// The order of the stages is fixed: blackout, allow-list block, random loss (Bernoulli or Gilbert-Elliott),
// policers (token buckets, scoped per flow, server port, server address, client or the whole link, matching all,
// UDP, QUIC or TCP), the drop-tail bottleneck queue at Rate, then propagation delay and jitter. Jitter never
// reorders: a packet never arrives before the one in front of it.
package emulate

import (
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"
)

// Proto is a packet's transport.
type Proto uint8

const (
	UDP Proto = iota + 1
	TCP
)

// Flow names a packet's flow. Client is the end that opened it.
type Flow struct {
	Proto          Proto
	Client, Server netip.AddrPort
}

// Packet is what the link sees of one packet.
type Packet struct {
	Size int
	Flow Flow
	// QUIC marks a UDP packet the observer recognises as QUIC; QUICLong marks a long-header one.
	QUIC, QUICLong bool
}

// Match selects the packets a policer or a block applies to.
type Match uint8

const (
	MatchAll Match = iota
	MatchUDP
	MatchQUIC
	MatchQUICLong
	MatchTCP
)

func (m Match) matches(p Packet) bool {
	switch m {
	case MatchUDP:
		return p.Flow.Proto == UDP
	case MatchQUIC:
		return p.Flow.Proto == UDP && p.QUIC
	case MatchQUICLong:
		return p.Flow.Proto == UDP && p.QUICLong
	case MatchTCP:
		return p.Flow.Proto == TCP
	}
	return true
}

// Scope is what one token bucket of a policer covers.
type Scope uint8

const (
	ScopeLink    Scope = iota // one bucket for everything matched
	ScopeFlow                 // per 5-tuple: a per-flow throttle (changing the source port escapes it)
	ScopePort                 // per server port (a port hop escapes it)
	ScopeAddress              // per server address (an address hop escapes it)
	ScopeClient               // per client address (nothing a client does escapes it)
)

// Policer drops what a token bucket of Bps bits per second and Burst bytes cannot pay for. A zero Burst selects
// defaultBurst (a token bucket with no room for one packet would drop everything at any rate).
type Policer struct {
	Scope Scope
	Match Match
	Bps   int64
	Burst int
}

// Window is a span of time since the link's first packet.
type Window struct{ From, To time.Duration }

// LossWindow is an extra loss probability during a window.
type LossWindow struct {
	Window
	Loss float64
}

// GilbertElliott is a two-state loss model: in the good state packets are lost with LossGood, in the bad state
// with LossBad; before each packet the state flips with PGoodToBad or PBadToGood.
type GilbertElliott struct {
	PGoodToBad, PBadToGood float64
	LossGood, LossBad      float64
}

// Config is one direction of a path. The zero value is a perfect wire.
type Config struct {
	// RateBps is the bottleneck rate in bits per second; 0 is unlimited (no queue either).
	RateBps int64
	// QueueBytes is the drop-tail queue; 0 selects one bandwidth-delay product, at least 64 KiB.
	QueueBytes int
	Delay      time.Duration
	// Jitter draws a delay in [0, Jitter) per packet; arrivals never reorder, so a packet that would overtake the
	// one in front arrives with it instead. Packets closer together than Jitter therefore see the running maximum
	// of their draws, not a uniform delay.
	Jitter time.Duration
	// Loss is a Bernoulli loss probability; GE, when set, replaces it.
	Loss float64
	GE   *GilbertElliott
	// LossWindows add a Bernoulli loss inside their windows (measured like Blackouts), after Loss or GE: a loss
	// episode, such as the FOCI loss-response detector's probe.
	LossWindows []LossWindow
	// Policers apply in order; a packet must pass every one that matches it.
	Policers []Policer
	// Blackouts drop everything inside their windows, measured from Epoch (or, if zero, from the link's first
	// packet). Give both directions of a path the same Epoch so their windows coincide.
	Blackouts []Window
	Epoch     time.Time
	// Block drops every packet it matches when BlockOn is set: an allow-list network that blocks UDP, or QUIC.
	Block   Match
	BlockOn bool
}

// Reason says why a packet was dropped.
type Reason uint8

const (
	Delivered Reason = iota
	DroppedBlackout
	DroppedBlocked
	DroppedLoss
	DroppedPolicer
	DroppedQueue
)

// Stats counts one link's packets. Delivered and BytesDelivered count packets when the link admits them (their
// arrival time is then fixed), not when they arrive.
type Stats struct {
	Sent, Delivered                                         uint64
	Blackout, Blocked, Loss, Policer, Queue, BytesDelivered uint64
}

type bucket struct {
	tokens float64
	at     time.Time
}

type inFlight struct {
	done time.Time
	size int
}

// Link is one direction. It is safe for concurrent use.
type Link struct {
	mu      sync.Mutex
	cfg     Config
	rng     *rand.Rand
	start   time.Time
	started bool
	bad     bool // Gilbert-Elliott state
	buckets []map[any]*bucket
	queue   []inFlight
	queued  int
	freeAt  time.Time
	last    time.Time // the latest arrival time handed out
	stats   Stats
}

// defaultBurst is a policer's burst when Config leaves it zero: one full-size packet.
const defaultBurst = 1500

// NewLink returns a link with cfg and seed.
func NewLink(cfg Config, seed uint64) *Link {
	cfg.Policers = append([]Policer(nil), cfg.Policers...)
	for i := range cfg.Policers {
		if cfg.Policers[i].Burst <= 0 {
			cfg.Policers[i].Burst = defaultBurst
		}
	}
	if cfg.QueueBytes == 0 && cfg.RateBps > 0 {
		bdp := int(cfg.RateBps / 8 * int64(2*cfg.Delay) / int64(time.Second))
		cfg.QueueBytes = max(bdp, 64<<10)
	}
	l := &Link{cfg: cfg, rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))}
	for range cfg.Policers {
		l.buckets = append(l.buckets, map[any]*bucket{})
	}
	return l
}

func scopeKey(s Scope, f Flow) any {
	switch s {
	case ScopeFlow:
		return f
	case ScopePort:
		return f.Server.Port()
	case ScopeAddress:
		return f.Server.Addr()
	case ScopeClient:
		return f.Client.Addr()
	}
	return struct{}{}
}

// Process takes p in at now and reports when it arrives, or why it was dropped. Calls must come with times that
// do not decrease.
func (l *Link) Process(now time.Time, p Packet) (time.Time, Reason) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.started {
		l.start, l.started = now, true
		if !l.cfg.Epoch.IsZero() {
			l.start = l.cfg.Epoch
		}
	}
	l.stats.Sent++
	since := now.Sub(l.start)
	for _, w := range l.cfg.Blackouts {
		if since >= w.From && since < w.To {
			l.stats.Blackout++
			return time.Time{}, DroppedBlackout
		}
	}
	if l.cfg.BlockOn && l.cfg.Block.matches(p) {
		l.stats.Blocked++
		return time.Time{}, DroppedBlocked
	}
	if l.lost() {
		l.stats.Loss++
		return time.Time{}, DroppedLoss
	}
	for _, w := range l.cfg.LossWindows {
		if since >= w.From && since < w.To && w.Loss > 0 && l.rng.Float64() < w.Loss {
			l.stats.Loss++
			return time.Time{}, DroppedLoss
		}
	}
	// Every matching bucket is refilled and checked first; only a packet that passes them all pays any.
	var charged [8]*bucket
	pay := charged[:0]
	for i, pol := range l.cfg.Policers {
		if pol.Bps <= 0 || !pol.Match.matches(p) {
			continue
		}
		key := scopeKey(pol.Scope, p.Flow)
		b := l.buckets[i][key]
		if b == nil {
			b = &bucket{tokens: float64(pol.Burst), at: now}
			l.buckets[i][key] = b
		}
		if now.After(b.at) {
			b.tokens = min(float64(pol.Burst), b.tokens+now.Sub(b.at).Seconds()*float64(pol.Bps)/8)
			b.at = now
		}
		if b.tokens < float64(p.Size) {
			l.stats.Policer++
			return time.Time{}, DroppedPolicer
		}
		pay = append(pay, b)
	}
	for _, b := range pay {
		b.tokens -= float64(p.Size)
	}
	depart := now
	if l.cfg.RateBps > 0 {
		for len(l.queue) > 0 && !l.queue[0].done.After(now) {
			l.queued -= l.queue[0].size
			l.queue = l.queue[1:]
		}
		if l.queued+p.Size > l.cfg.QueueBytes {
			l.stats.Queue++
			return time.Time{}, DroppedQueue
		}
		begin := now
		if l.freeAt.After(now) {
			begin = l.freeAt
		}
		l.freeAt = begin.Add(time.Duration(int64(p.Size) * 8 * int64(time.Second) / l.cfg.RateBps))
		l.queue = append(l.queue, inFlight{done: l.freeAt, size: p.Size})
		l.queued += p.Size
		depart = l.freeAt
	}
	arrive := depart.Add(l.cfg.Delay)
	if l.cfg.Jitter > 0 {
		arrive = arrive.Add(time.Duration(l.rng.Int64N(int64(l.cfg.Jitter))))
	}
	if l.last.After(arrive) {
		arrive = l.last
	}
	l.last = arrive
	l.stats.Delivered++
	l.stats.BytesDelivered += uint64(p.Size)
	return arrive, Delivered
}

func (l *Link) lost() bool {
	if ge := l.cfg.GE; ge != nil {
		if l.bad {
			if l.rng.Float64() < ge.PBadToGood {
				l.bad = false
			}
		} else if l.rng.Float64() < ge.PGoodToBad {
			l.bad = true
		}
		loss := ge.LossGood
		if l.bad {
			loss = ge.LossBad
		}
		return loss > 0 && l.rng.Float64() < loss
	}
	return l.cfg.Loss > 0 && l.rng.Float64() < l.cfg.Loss
}

// Stats returns the counters.
func (l *Link) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}
