//go:build sim

// Package sim is Cuven Sim (DESIGN12 §6, ROADMAP16 decision 2): the client, the relay and an impaired path in
// virtual time, inside one testing/synctest bubble. It is developer tooling (tag sim), never linked into a
// framework.
//
// # Spike (N13), result
//
// Gate: "handshake and bulk transfer in the bubble with gVisor goroutines blocking durably; else a fluid TCP model
// calibrated in real time replaces it". Measured on linux/amd64, Go 1.26.11, the vendored quic-go fork and gVisor:
//
//   - QUIC passes. The quic-go fork runs unmodified over Endpoint (a net.PacketConn on channels and timers): a
//     handshake in 41.8 ms of virtual time on a 40 ms RTT path, and a 20 MiB download through a 20 Mbit/s
//     bottleneck at 19.43 Mbit/s goodput, 59× faster than real time on one core (GOMAXPROCS=1; 29× with 4).
//     quic-go's monotime reads time.Since of a real start instant, which stays consistent in the bubble, so the
//     handshake and the RTT figures come out right without quic-go patch 14 (the monotime pin) for these cells.
//   - gVisor fails. Its TCP processors park through runtime.gopark with the plain "select" wait reason, which the
//     runtime does not count as durably blocked, so a bubble holding a gVisor stack never advances its clock
//     (TestSpikeGVisorDurability keeps asserting this). The TCP side of the A/B therefore uses the gate's
//     alternative, a model, built here at segment level rather than as a fluid: TCPDownload (SACK, NewReno-style
//     recovery points, RFC 6298 timers, Reno or CUBIC with HyStart++) runs on the same Path as QUIC, so policers,
//     queues and loss hit both carriers alike. Its calibration against kernel TCP in the real-time harness is a Sim
//     row (F8), not part of the spike.
//
// The impairments here are the spike's own minimal set (bottleneck rate, drop-tail queue, delay, seeded random
// loss, token-bucket policer); they move onto WP-LAB's advlab/emulate, the single impairment library, once it lands.
// Not yet in the bubble: wireguard-go, the real carriers (wg's HTTPS/3 dialer needs a seam), the relay and cover;
// those are the Sim rows of W2–W3.
//
// # Calibration (F8), status
//
// Not met in full. Run Run (the raw quic-go cells) and the Sim's policers lose about 60 % as much as the real tunnel.
// RunStack (the real client, relay and WireGuard server in the bubble, TestStackCalibration) closes most of that gap
// against the real-time harness's windows (core/pathclass/testdata): mean downstream loss on policed-10mbit-64k
// 1.36 % against 1.16–1.29 %, udp-policed-2mbit 6.2 % against 6.6–8.9 %, lossy-1pct 0.91 % against 0.92–1.06 %.
// Still apart: the goodput behind the 2 Mbit/s policer (2.0 against 1.4 Mbit/s), the bloated line's RTT (90 against
// 180–300 ms: the TCP model fills the queue more slowly than gVisor's TCP) and the client's upstream packet count
// (0.8–0.9 against 0.35–0.5 per downstream packet: gVisor acknowledges less often). DESIGN12's gate (goodput within
// 5 %, RTT and loss within 10 %, the same carrier decision in 90 % of runs, 24 cells) is not claimed.
package sim

import (
	"math/rand/v2"
	"sync"
	"time"
)

// Impairment describes one direction of a path.
type Impairment struct {
	// RateBps is the bottleneck rate in bits per second; 0 is unlimited.
	RateBps int64
	// Delay is the one-way propagation delay.
	Delay time.Duration
	// QueueBytes is the drop-tail queue of the bottleneck; 0 selects one bandwidth-delay product (at least 64 KiB).
	QueueBytes int
	// Loss is the probability of dropping a packet at random, before the queue.
	Loss float64
	// GE, when GEGoodToBad > 0, adds Gilbert-Elliott bursts before the queue (the lab's emulate.GilbertElliott):
	// per packet, a good state turns bad with GEGoodToBad and a bad one good with GEBadToGood; a packet sent in the
	// bad state is lost with GELossBad.
	GEGoodToBad, GEBadToGood, GELossBad float64
	// PolicerBps and PolicerBurst, when PolicerBps > 0, drop every packet that a token bucket of that rate and burst
	// (bytes) cannot pay for, before the queue: a per-flow policer.
	PolicerBps   int64
	PolicerBurst int
	// Jitter adds a uniform extra delay in [0, Jitter) to each packet, never reordering (a packet never arrives
	// before the one sent ahead of it).
	Jitter time.Duration
	// Overhead is added to each packet's length wherever the link counts bytes (policer, queue, rate, delivered
	// bytes): 28 is IPv4's and UDP's headers, which a real link carries. 0 counts the UDP payload alone.
	Overhead int
	// MaxPayload, when > 0, drops every packet whose UDP payload is longer: a path MTU less the headers (1472 for
	// a 1500-byte IPv4 path).
	MaxPayload int
}

// Packet is one datagram on the path.
type Packet struct {
	Data     []byte
	From, To int
}

// Stats counts one direction's packets.
type Stats struct {
	Sent, Delivered, DroppedLoss, DroppedPolicer, DroppedQueue, DroppedMTU uint64
	BytesDelivered                                                         uint64
}

// link is one direction: packets enter at send, wait for the bottleneck, and arrive after the delay.
type link struct {
	mu       sync.Mutex
	imp      Impairment
	rng      *rand.Rand
	deliver  func(Packet)
	queued   int       // bytes waiting for or in serialisation
	freeAt   time.Time // when the bottleneck finishes the last queued packet
	tokens   float64
	tokensAt time.Time
	// lastArrive keeps jittered packets in order.
	lastArrive time.Time
	stats      Stats
	geBad      bool
}

func newLink(imp Impairment, seed uint64, deliver func(Packet)) *link {
	return &link{imp: withQueue(imp), rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), deliver: deliver, tokens: float64(imp.PolicerBurst)}
}

// withQueue fills in the default queue of one bandwidth-delay product, at least 64 KiB.
func withQueue(imp Impairment) Impairment {
	if imp.QueueBytes == 0 && imp.RateBps > 0 {
		bdp := int(imp.RateBps / 8 * int64(2*imp.Delay) / int64(time.Second))
		imp.QueueBytes = max(bdp, 64<<10)
	}
	return imp
}

// set changes the link's impairment from now on; packets already queued keep their schedule.
func (l *link) set(imp Impairment) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if imp.PolicerBps > 0 && l.imp.PolicerBps == 0 {
		l.tokens, l.tokensAt = float64(imp.PolicerBurst), time.Time{}
	}
	l.imp = withQueue(imp)
}

// send takes a packet into the link. Timers carry it: under synctest they run on virtual time.
func (l *link) send(p Packet) {
	l.mu.Lock()
	now := time.Now()
	l.stats.Sent++
	if l.imp.Loss > 0 && l.rng.Float64() < l.imp.Loss {
		l.stats.DroppedLoss++
		l.mu.Unlock()
		return
	}
	if l.imp.GEGoodToBad > 0 {
		if l.geBad {
			l.geBad = l.rng.Float64() >= l.imp.GEBadToGood
		} else {
			l.geBad = l.rng.Float64() < l.imp.GEGoodToBad
		}
		if l.geBad && l.rng.Float64() < l.imp.GELossBad {
			l.stats.DroppedLoss++
			l.mu.Unlock()
			return
		}
	}
	if l.imp.MaxPayload > 0 && len(p.Data) > l.imp.MaxPayload {
		l.stats.DroppedMTU++
		l.mu.Unlock()
		return
	}
	n := len(p.Data) + l.imp.Overhead
	if l.imp.PolicerBps > 0 {
		if !l.tokensAt.IsZero() {
			l.tokens = min(float64(l.imp.PolicerBurst), l.tokens+now.Sub(l.tokensAt).Seconds()*float64(l.imp.PolicerBps)/8)
		}
		l.tokensAt = now
		if l.tokens < float64(n) {
			l.stats.DroppedPolicer++
			l.mu.Unlock()
			return
		}
		l.tokens -= float64(n)
	}
	var arrive time.Time
	if l.imp.RateBps > 0 {
		if l.queued+n > l.imp.QueueBytes {
			l.stats.DroppedQueue++
			l.mu.Unlock()
			return
		}
		start := now
		if l.freeAt.After(now) {
			start = l.freeAt
		}
		l.freeAt = start.Add(time.Duration(int64(n) * 8 * int64(time.Second) / l.imp.RateBps))
		l.queued += n
		done := l.freeAt
		arrive = done.Add(l.imp.Delay)
		time.AfterFunc(done.Sub(now), func() {
			l.mu.Lock()
			l.queued -= n
			l.mu.Unlock()
		})
	} else {
		arrive = now.Add(l.imp.Delay)
	}
	if l.imp.Jitter > 0 {
		arrive = arrive.Add(time.Duration(l.rng.Int64N(int64(l.imp.Jitter))))
		if arrive.Before(l.lastArrive) {
			arrive = l.lastArrive
		}
		l.lastArrive = arrive
	}
	l.mu.Unlock()
	time.AfterFunc(arrive.Sub(now), func() {
		l.mu.Lock()
		l.stats.Delivered++
		l.stats.BytesDelivered += uint64(n)
		l.mu.Unlock()
		l.deliver(p)
	})
}

func (l *link) snapshot() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

// Path joins two endpoints, 0 (the client) and 1 (the relay), with one impaired link per direction.
type Path struct {
	up, down *link
	ends     [2]*Endpoint
	// Tap, when set before the path carries anything, sees every packet an endpoint sends (arrived false, before
	// the link's loss and delay) and every packet delivered to an endpoint (arrived true), on the sender's or the
	// link's goroutine. from is the sending endpoint.
	Tap func(from, size int, arrived bool)
}

// NewPath returns a path with the given impairments upstream (0 → 1) and downstream (1 → 0) and its two endpoints.
// Create it inside the bubble that uses it.
func NewPath(up, down Impairment, seed uint64) *Path {
	p := &Path{}
	p.ends[0] = newEndpoint(0, p)
	p.ends[1] = newEndpoint(1, p)
	deliver := func(pk Packet) {
		if p.Tap != nil {
			p.Tap(pk.From, len(pk.Data), true)
		}
		p.ends[pk.To].arrive(pk)
	}
	p.up = newLink(up, seed, deliver)
	p.down = newLink(down, seed+1, deliver)
	return p
}

// Set changes the impairments from now on (a time-varying cell).
func (p *Path) Set(up, down Impairment) {
	p.up.set(up)
	p.down.set(down)
}

// Endpoint returns endpoint i (0 the client, 1 the relay).
func (p *Path) Endpoint(i int) *Endpoint { return p.ends[i] }

// Stats returns the counters upstream and downstream.
func (p *Path) Stats() (up, down Stats) { return p.up.snapshot(), p.down.snapshot() }

func (p *Path) send(from int, data []byte) {
	pk := Packet{Data: data, From: from, To: 1 - from}
	if p.Tap != nil {
		p.Tap(from, len(data), false)
	}
	if from == 0 {
		p.up.send(pk)
	} else {
		p.down.send(pk)
	}
}
