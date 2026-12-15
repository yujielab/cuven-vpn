package wg

import (
	"context"
	"sync/atomic"
	"time"
)

// Stream arming (built in, on by default: a bug fix; lab kill-switch name "throttle-arm") and the fast throttle path
// (EnableFastThrottle; built in, on by default since the R20 integration, lab kill-switch name "throttle-fast"). Its
// thresholds come from n ≤ 2 lab runs and the final form has not been lab-run; its guard against random loss is
// unit-tested (TestFastSignatureNotOnRandomLoss, TestFastSignature's one-burst cases), and a signature only starts
// the fast path's 6 s TCP A/B (fastTrial), which returns to HTTP/3 unless TCP is clearly faster.
//
// Two things keep the measured-then-switch controller (carriers_throttle.go) from helping on a path whose UDP an ISP
// polices to 1–2 Mbit/s while TCP passes:
//
//  1. Its windows are armed by WireGuard data sent through the manager (sentFramed). With TCP 加速 (TCP-TERM,
//     DefaultOn in 标准) a device's TCP rides CONNECT streams on the QUIC connection and never passes sentFramed, so
//     a tunnel that carries only TCP arms no window and the controller never looks. EnableThrottleStreamArm makes a
//     terminated connection's reads and writes arm the windows as a WireGuard data packet does.
//  2. Once it looks, it needs the 60 s dwell after the carrier came up, two of three 10 s windows, a new source
//     port, another 60 s dwell and a 15 s TCP A/B. EnableFastThrottle adds a second, much shorter path to a TCP A/B
//     (fastTrial, 6 s) for the one case that is unambiguous: a policer signature.
//
// The signature, over the last fastHorizon of fastSlot samples of the QUIC connection's counters, in either
// direction:
//
//   - heavy loss: at least loss (18 %) of at least minPackets (300) packets: set so that random loss of up to 10 %
//     makes no signature at any packet rate (TestFastSignatureNotOnRandomLoss; it was 8 % of 150, which a 10 % path
//     passes). A token bucket drops whatever exceeds its
//     rate, so a sender that does not halve on loss (TCP-TERM's loss-tolerant download controller, BBR) loses a
//     large, load-dependent share; random loss of the few percent a usable path has stays far below it;
//   - persistent: every third of the horizon lost at least suspectLoss, so one burst (a slow-start overshoot into a
//     drop-tail queue, a handover) is not a signature;
//   - no queue: the smoothed RTT is not inflated (below max(2·MinRTT, MinRTT + shapedDelay)): a policer drops
//     without queueing, where a slow or bloated line fills its queue first (Flach et al., SIGCOMM 2016 §3).
//
// A second rule catches the plain case at lower packet counts: strongLoss (30 %) in each of the last strongSlots
// slots (1.5 s), loss of at least suspectLoss in the horizon's first third (so it is not one burst), again without
// RTT inflation. In the lab a 1 or 2 Mbit/s policer under the relay's BBR download shows
// about 50 % in every slot from the first; no random-loss path that still carries traffic comes near it.
//
// On a signature the controller goes straight to the TCP A/B (no source-port step: TCP cures a per-flow policer
// too, and the A/B measures the cure), after fastDwell instead of switchDwell, with fastTrial instead of
// trialWindow and QUIC's rate over the horizon as the baseline. Everything after that is the controller's: TCP
// stays only if it carried trialGain times QUIC's rate, the verdict lives verdictBase and doubles, a network gets at
// most one A/B per verdictBase (carrierMemory.startTrial), and the arbiter records the change. A relapse during a
// probation and a verdict in force take the same shortcut. The signature only decides when the A/B starts; the
// A/B decides whether TCP stays, so a false signature costs one short trial per verdictBase, never a wrong carrier;
// but the move to TCP resets TCP 加速's terminated connections (each lives on one carrier connection), which is why
// both rules need loss across the whole horizon. A move that fails (the TCP dial fails) holds the fast path off on
// that network (fastState.backoff).
//
// Not done, on purpose: resetting TCP 加速's terminated connections at the move (tcpTerm.reset from the supervisor)
// so they need not crawl on the retired, throttled QUIC connection for retireDelay. Tried at 3d11b09 and measured
// (n=10, UDP policed to 1 Mbit/s mid-transfer): after the reset no inner TCP carried data again for the rest of the
// run, on either carrier, so the A/B saw an idle TCP and returned to QUIC. Removed; the cause is not yet found.
//
// Tells: none beyond the controller's own A/B (a TCP connection to the relay's port during a QUIC session, which
// today's remedy 2 already opens, later). The sampler reads counters only; nothing is sent, persisted or logged.
// Cost: one stats read per fastSlot while a throttle window is armed or packets flow, none while idle.
var (
	throttleStreamArm atomic.Bool
	throttleFast      atomic.Bool
)

// EnableThrottleStreamArm makes TCP 加速's terminated connections arm the throttle controller's windows. Built in
// (builtin.go): in shipped 标准 a tunnel that carried only TCP never closed a window, so rule R1 never saw a
// throttled path (lab, UDP policed to 1 Mbit/s mid-download, n=10: no move to TCP in 120 s). Read live.
func EnableThrottleStreamArm(on bool) { throttleStreamArm.Store(on) }

// EnableFastThrottle turns the policer-signature path to the TCP A/B on or off (built in, on by default). It includes
// EnableThrottleStreamArm's arming. Read live.
func EnableFastThrottle(on bool) { throttleFast.Store(on) }

// fastParams are the fast path's durations and thresholds. The defaults were set from the lab's policer and control
// cells (docs/research/r18-robustness/udp-throttle.md); tests shorten the durations.
type fastParams struct {
	slot       time.Duration // one sample
	horizon    int           // slots judged together; a multiple of 3
	minPackets uint64        // packets a direction needs over the horizon
	loss       float64       // heavy loss over the horizon
	dwell      time.Duration // after a carrier change or a remedy
	trial      time.Duration // the A/B on TCP
	// The short rule: strongLoss in each of the last strongSlots slots, each with at least strongPackets packets
	// (0 slots: off).
	strongSlots   int
	strongLoss    float64
	strongPackets uint64
}

var fastDefaults = fastParams{
	slot:       500 * time.Millisecond,
	horizon:    6,
	minPackets: 300,
	loss:       0.18,
	dwell:      2 * time.Second,
	trial:      6 * time.Second,

	strongSlots:   3,
	strongLoss:    0.30,
	strongPackets: 30,
}

// fastSample is one slot's counter deltas.
type fastSample struct {
	sent, lost, received, missing uint64
	bytes                         uint64 // both directions, on the wire
	srtt, minRTT                  time.Duration
	elapsed                       time.Duration
}

// fastState is the fast path's part of the supervisor.
type fastState struct {
	timer   *time.Timer
	carrier *activeCarrier
	base    carrierStats
	at      time.Time
	// ring holds the latest samples, oldest first, at most params.horizon.
	ring []fastSample
	idle int // consecutive slots without packets
	// baseline and pending carry a signature's QUIC rate into the A/B it starts.
	baseline float64
	pending  bool
	// backoff holds the fast path off on backoffNet after a move to TCP that did not happen (the TCP dial failed).
	backoff      time.Duration
	backoffUntil time.Time
	backoffNet   string
}

// fastMaxBackoff caps the fast path's hold-off after failed moves to TCP.
const fastMaxBackoff = 10 * time.Minute

// fastTraceHook, when set (a lab trace; nothing in this tree sets it), receives every sample and decision.
var fastTraceHook func(event string, s fastSample, signature bool)

// fastEnabled reports whether the fast path acts for m: the process-wide switch, or a test's own manager.
func (m *carrierManager) fastEnabled() bool { return m.fastOverride || throttleFast.Load() }

// fastOn reports whether the sampler runs.
func (m *carrierManager) fastOn() bool { return m.fastEnabled() || fastTraceHook != nil }

// noteStreamActivity arms a throttle window for traffic that does not pass sentFramed (TCP-TERM's streams).
func (m *carrierManager) noteStreamActivity() {
	if !throttleStreamArm.Load() && !m.fastEnabled() {
		return
	}
	if !m.sendSeen.Load() && m.sendSeen.CompareAndSwap(false, true) {
		post(m.throttle)
	}
}

// fastArm starts the sampler on the current QUIC carrier (armWindow calls it).
func (m *carrierManager) fastArm(s *supervisor) {
	f := &s.fast
	if !m.fastOn() || f.timer != nil {
		return
	}
	ac := m.current.Load()
	if ac == nil || ac.conn.kind() != CarrierHTTPS3 {
		return
	}
	if f.carrier != ac {
		f.ring = f.ring[:0]
	}
	f.carrier, f.base, f.at, f.idle = ac, ac.conn.stats(), time.Now(), 0
	f.timer = time.NewTimer(m.fast.slot)
}

// fastReset forgets the samples: what follows is new evidence (a migration, a new carrier).
func (s *supervisor) fastReset() {
	stopTimer(&s.fast.timer)
	s.fast.carrier, s.fast.ring, s.fast.pending = nil, s.fast.ring[:0], false
}

// fastTick closes one slot and acts on a signature.
func (m *carrierManager) fastTick(ctx context.Context, s *supervisor) {
	f := &s.fast
	f.timer = nil
	ac := m.current.Load()
	if !m.fastOn() || ac == nil || ac != f.carrier || ac.conn.kind() != CarrierHTTPS3 {
		s.fastReset()
		return
	}
	now := time.Now()
	stats := ac.conn.stats()
	sample := fastSample{
		sent: delta(stats.packetsSent, f.base.packetsSent), lost: delta(stats.packetsLost, f.base.packetsLost),
		received: delta(stats.packetsReceived, f.base.packetsReceived), missing: delta(stats.packetsMissing, f.base.packetsMissing),
		bytes: delta(stats.bytesSent, f.base.bytesSent) + delta(stats.bytesReceived, f.base.bytesReceived),
		srtt:  stats.srtt, minRTT: stats.minRTT, elapsed: now.Sub(f.at),
	}
	f.base, f.at = stats, now
	if len(f.ring) >= m.fast.horizon {
		copy(f.ring, f.ring[1:])
		f.ring = f.ring[:m.fast.horizon-1]
	}
	f.ring = append(f.ring, sample)
	if sample.sent+sample.received < fastIdlePackets {
		f.idle++
	} else {
		f.idle = 0
	}
	signature := m.fast.signature(f.ring, m.health)
	if fastTraceHook != nil {
		fastTraceHook("slot", sample, signature)
	}
	// The sampler runs while a window is armed or packets flow; an idle tunnel stops it until the next window.
	if s.throttle.windowTimer != nil || f.idle < fastIdleSlots {
		f.timer = time.NewTimer(m.fast.slot)
	}
	if signature && m.fastEnabled() {
		m.fastRemedy(ctx, s, ac, now)
	}
}

// fastIdlePackets is the fewest packets, sent and received, of a slot with traffic; after fastIdleSlots slots below
// it and no armed window the sampler stops.
const (
	fastIdlePackets = 4
	fastIdleSlots   = 4
)

// signature reports the policer signature over ring (see the file comment).
func (p fastParams) signature(ring []fastSample, h healthConfig) bool {
	if len(ring) == 0 {
		return false
	}
	last := ring[len(ring)-1]
	if last.minRTT <= 0 || last.srtt >= max(2*last.minRTT, last.minRTT+h.shapedDelay) {
		return false
	}
	if n := p.strongSlots; n > 0 && len(ring) >= n && p.horizon >= 3 && len(ring) >= p.horizon {
		down, up := true, true
		for _, s := range ring[len(ring)-n:] {
			d, u := s.received+s.missing, s.sent
			down = down && d >= p.strongPackets && float64(s.missing) >= p.strongLoss*float64(d)
			up = up && u >= p.strongPackets && float64(s.lost) >= p.strongLoss*float64(u)
		}
		// Persistence: the loss must also reach back to the start of the horizon. One 1.5 s burst (Wi-Fi interference,
		// a roam on the same gateway) is not a policer, and the move to TCP it would start resets TCP 加速's
		// connections (review R20).
		var fd, fdl, fu, ful uint64
		for _, s := range ring[len(ring)-p.horizon : len(ring)-p.horizon+p.horizon/3] {
			fd, fdl = fd+s.received+s.missing, fdl+s.missing
			fu, ful = fu+s.sent, ful+s.lost
		}
		down = down && fdl > 0 && float64(fdl) >= h.suspectLoss*float64(fd)
		up = up && ful > 0 && float64(ful) >= h.suspectLoss*float64(fu)
		if down || up {
			return true
		}
	}
	if len(ring) < p.horizon || p.horizon < 3 {
		return false
	}
	ring = ring[len(ring)-p.horizon:]
	third := p.horizon / 3
	judge := func(packets, lost func(fastSample) uint64) bool {
		var total, gone uint64
		for i := 0; i < 3; i++ {
			var n, l uint64
			for _, s := range ring[i*third : (i+1)*third] {
				n += packets(s)
				l += lost(s)
			}
			if l == 0 || float64(l) < h.suspectLoss*float64(n) {
				return false
			}
			total += n
			gone += l
		}
		return total >= p.minPackets && float64(gone) >= p.loss*float64(total)
	}
	down := judge(func(s fastSample) uint64 { return s.received + s.missing }, func(s fastSample) uint64 { return s.missing })
	up := judge(func(s fastSample) uint64 { return s.sent }, func(s fastSample) uint64 { return s.lost })
	return down || up
}

// rate is the ring's bytes per second on the wire, both directions.
func fastRate(ring []fastSample) float64 {
	var bytes uint64
	var elapsed time.Duration
	for _, s := range ring {
		bytes += s.bytes
		elapsed += s.elapsed
	}
	if elapsed <= 0 {
		return 0
	}
	return float64(bytes) / elapsed.Seconds()
}

// fastTable is the fast path's remedies: the moves to TCP only.
var fastTable = remedyTable{remedyRelapseTCP, remedyVerdictTCP, remedyTrialTCP}

// fastRemedy acts on a policer signature on the QUIC carrier ac: the controller's own plan restricted to the moves
// to TCP, with the fast dwell.
func (m *carrierManager) fastRemedy(ctx context.Context, s *supervisor, ac *activeCarrier, now time.Time) {
	t := &s.throttle
	hint := m.currentHint()
	network := hint.Key()
	if s.fast.backoffNet == network && now.Before(s.fast.backoffUntil) {
		return
	}
	memory := &m.caches.memory
	probation := !s.upgradedAt.IsZero() && s.upgradedTo == CarrierHTTPS3 && s.upgradedOn == network
	last, _ := memory.lastVerdict(s.upgradedOn)
	in := arbiterInput{
		blocked: t.trial != nil || m.sinceChange(now) < m.fast.dwell || now.Sub(t.remedyAt) < m.fast.dwell,
		relapse: probation && last == verdictTCPBetter,
		tcp:     m.tcpRemedy(now),
		verdict: memory.activeVerdict(network, now),
	}
	steps := fastTable.plan(in)
	if len(steps) == 0 {
		return
	}
	if !steps[0].final() {
		m.restartProbation(s)
	}
	s.fast.baseline, s.fast.pending = fastRate(s.fast.ring), true
	defer func() { s.fast.pending = false }()
	for _, k := range steps {
		if !s.arbiter.admit(time.Now(), k, causeMeasured, network) {
			if k.final() {
				return
			}
			continue
		}
		if fastTraceHook != nil {
			fastTraceHook("remedy", fastSample{}, true)
		}
		if m.applyRemedy(ctx, s, ac, hint, k, now) || k.final() {
			if m.carrier() == CarrierTCP {
				fastRemedies.Add(1)
				s.fast.backoff = 0
				return
			}
			// The move did not happen: the TCP dial failed without marking TCP unsupported (a reset, a timeout). Hold
			// the fast path off on this network from switchDwell, doubling to fastMaxBackoff, so a failing TCP leg is
			// not dialed again every fastDwell while a verdict lives (review R20: a SYN to the relay every 2 s for up to
			// verdictMax is a tell, and each dial holds the supervisor).
			s.fast.backoff = min(max(2*s.fast.backoff, m.health.switchDwell), fastMaxBackoff)
			s.fast.backoffUntil, s.fast.backoffNet = time.Now().Add(s.fast.backoff), network
			return
		}
	}
}

// fastRemedies counts the moves to TCP the fast path started (FastThrottleRemedies).
var fastRemedies atomic.Uint64

// FastThrottleRemedies is how many moves to TCP (A/Bs, relapses, verdicts in force) the fast path has started in
// this process, for 诊断 and the lab.
func FastThrottleRemedies() uint64 { return fastRemedies.Load() }

// streamActive is the callback a terminated connection calls on every read and write, or nil without a manager.
func (t *tcpTerm) streamActive() func() {
	if t.mgr == nil {
		return nil
	}
	return t.mgr.noteStreamActivity
}
