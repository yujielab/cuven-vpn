package wg

import (
	"context"
	"encoding/binary"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// coverLink is what client obfuscation needs from the tunnel. The carrier
// manager (unit 1) implements it. Every method is safe for concurrent use and
// never blocks.
type coverLink interface {
	// sendCover seals body as a Cover envelope sized like Data of dataLen
	// bytes and writes it with carrierConn.writeCover on the current
	// carrier. It returns the envelope length, or false when there is no
	// carrier or the envelope was dropped.
	sendCover(body []byte, dataLen int) (wire int, ok bool)
	// sendData seals payload, a WireGuard message, as Data and writes it on
	// the carrier current at the time of the call; it drops it when there is
	// none. The level 2 delay line releases packets through it.
	sendData(payload []byte)
	// maxDataLen is the current carrier's maxEnvelope minus the version 3
	// overhead, or 0 without a carrier.
	maxDataLen() int
	// stats are the current carrier's counters; zero without a carrier.
	stats() carrierStats
	// carrier is the current carrier's kind, or CarrierNone.
	carrier() Carrier
	// relayCoverLevel is the level the relay granted on the current carrier
	// (cuventransport.RelayFeatures.CoverLevel), or cover.Off.
	relayCoverLevel() cover.Level
	// lastActivity is when an envelope was last sent or received on any
	// carrier of this tunnel.
	lastActivity() time.Time
	// keepalive makes wireguard-go send a keepalive now, or start a
	// handshake when it has no current keypair (Peer.SendKeepalive).
	keepalive()
	// innerIdle reports whether the tunnel is locally idle (COST-5a: no inner
	// packet for 30 s, or asleep).
	innerIdle() bool
}

// idleKeepers is the idle-keeper switch (EnableIdleKeepers), built in and on by default (builtin.go; not 高安全: mobile row).
var idleKeepers atomic.Bool

// idleRampMin and idleRampMax bound the randomized ramp over which the keepers widen after the idle boundary.
// Variables for tests; each obfuscation copies them when it is made.
var idleRampMin, idleRampMax = 30 * time.Second, 120 * time.Second

// EnableIdleKeepers turns the idle-keeper experiment on or off for every tunnel. Once a tunnel is locally idle
// (COST-5a), the keepers' silences widen over a randomized 30–120 s ramp (so the onset is no fixed timer, R4) from
// today's ranges to cover.IdleKeeperMin–IdleKeeperMax; at the end of the ramp the WireGuard keepalive is the single
// keeper (it refreshes the relay session, QUIC's idle timer and the NAT binding alike), and the QUIC keeper's cover
// stops. The first inner packet returns both to today's ranges at once. The connect and idle-end episodes are
// unchanged. On by default (built in, 标准 and 智能): 高安全 keeps today's idle rhythm (the mobile row excludes it).
func EnableIdleKeepers(on bool) { idleKeepers.Store(on) }

const (
	// coverOverhead is the fixed length a version 3 envelope adds.
	coverOverhead = cuventransport.MaxDatagramSize - cuventransport.MaxPayloadSize
	// maxScheduledCover bounds the dummies waiting in the schedule, for
	// example while no carrier drains it.
	maxScheduledCover = 2048
)

// clientObfuscation is the client half of traffic obfuscation for one Cuven
// WG tunnel. It is the fixed cover engine of ROADMAP16 decision 11: the
// keepers that replace the fixed keepalives, the budget, the caps, yielding
// under congestion, pacing and, at level 2, the delay line. When cover is
// scheduled is decided by cover machines (core/cover, the Cuven Machine
// Runtime): the built-in machines v1 are the FRONT episodes, flow blunting
// and, at level 2, gap filling of earlier stages. All methods accept a nil
// receiver, which means level 0 and changes nothing.
//
// One goroutine (run) owns the timers. The data path only updates atomics,
// except when it starts an episode or a gap-filling burst, so the keepers
// re-arm from what they find when their timer fires instead of being woken
// for every packet: a deadline only ever moves later while the timer is
// armed, or, for the passive keeper, the loop is woken when it has none.
type clientObfuscation struct {
	_ [0]func()

	level   cover.Level
	state   *cover.State
	cost    func() (expensive, constrained bool)
	link    coverLink
	clock   func() time.Time
	epoch   time.Time
	wake    chan struct{}
	running atomic.Bool

	coverSent, coverReceived atomic.Uint64
	// ledger tags the tunnel's non-payload bytes by source (cover/budget.go).
	ledger cover.Ledger
	// unearned holds real Data envelope bytes not yet credited to the
	// budget; credit is only spent by the run loop, so it folds them in
	// first.
	unearned atomic.Uint64

	// Ticks are nanoseconds since epoch plus one; zero means none.
	lastWG       atomic.Int64 // A WireGuard message was sent or received.
	passiveFrom  atomic.Int64 // First transport data received since the last send.
	passiveArmed atomic.Bool  // The run loop has a passive deadline armed.
	lastReal     atomic.Int64 // Inner transport data with content, in either direction.

	mu       sync.Mutex
	rng      *rand.Rand
	schedule cover.Schedule
	sizes    cover.Sizes    // Upstream real sizes.
	machines *cover.Runtime // The cover machines; they draw from rng.
	// builtins runs the built-in machines on a constrained path (Low Data
	// Mode turns module machines off) when machines runs a module's set; nil
	// when machines is the built-in set itself.
	builtins     *cover.Runtime
	moduleCover  bool
	push         func(cover.Event)
	capLevel     cover.Level
	packets      cover.Bucket
	bytes        cover.Bucket
	startupUntil time.Time
	wgDelay      time.Duration
	// stretched: the idle-keeper ramp has begun (idleKeepers); real data ends it. An atomic so that the receive
	// path's check costs one load with the switch off.
	stretched atomic.Bool
	// idleFrom is the tick the ramp began, ramp its length, quicOff that it is complete (the WireGuard keepalive
	// is the single keeper). rampMin and rampMax are idleRampMin and idleRampMax as made. o.mu holds them.
	idleFrom         int64
	ramp             time.Duration
	quicOff          bool
	rampMin, rampMax time.Duration
	// aligned mirrors quicOff for the health monitor; keeperFired is signalled when the single keeper sends its
	// keepalive, so the monitor's probe rides the same radio wake (alignedKeeper).
	aligned      atomic.Bool
	keeperFired  chan struct{}
	ramps        atomic.Int64 // Idle ramps begun (tests).
	wgAttempt    int64        // Tick of the keeper's last keepalive.
	passiveFor   int64        // passiveFrom value passiveDelay was drawn for.
	passiveDelay time.Duration
	quicDelay    time.Duration
	quicAttempt  time.Time
	delay        *cover.DelayLine // Level 2 only.
}

// newClientObfuscation returns nil for cover.Off. state may be nil. cost
// reports whether the current network is expensive or constrained.
func newClientObfuscation(level cover.Level, state *cover.State, cost func() (expensive, constrained bool), link coverLink) *clientObfuscation {
	return newClientObfuscationWith(level, state, cost, link, time.Now, cover.NewRand())
}

// newClientObfuscationWith is newClientObfuscation with a clock and random
// source, for tests.
func newClientObfuscationWith(level cover.Level, state *cover.State, cost func() (expensive, constrained bool),
	link coverLink, clock func() time.Time, rng *rand.Rand) *clientObfuscation {
	if level == cover.Off || !level.Valid() || link == nil {
		return nil
	}
	if state == nil {
		state = cover.NewState()
	}
	o := &clientObfuscation{
		level:       level,
		state:       state,
		cost:        cost,
		link:        link,
		clock:       clock,
		epoch:       clock(),
		wake:        make(chan struct{}, 1),
		rng:         rng,
		rampMin:     idleRampMin,
		rampMax:     idleRampMax,
		keeperFired: make(chan struct{}, 1),
	}
	o.lastWG.Store(1)
	o.lastReal.Store(1)
	o.wgDelay = cover.WGKeepalive(rng)
	o.quicDelay = cover.QUICKeeper(rng)
	o.quicAttempt = o.epoch
	// The engine bounds the schedule whatever the machines do; the built-in
	// machines stop at maxScheduledCover themselves (InRoom).
	o.push = func(e cover.Event) {
		if o.schedule.Len() < maxScheduledCover+cover.MaxEmit {
			o.schedule.Push(e)
		}
	}
	o.machines = cover.NewRuntime(cover.BuiltinClient(), rng, o.epoch, state.ConnectEpisode)
	if set := currentCoverMachines(); set != nil {
		o.builtins, o.moduleCover = o.machines, true
		o.machines = cover.NewRuntime(set, rng, o.epoch, state.ConnectEpisode)
	}
	if level == cover.Strong {
		o.delay = cover.NewDelayLine(cover.Client(cover.Strong, false, false).MaxJitter,
			rand.New(rand.NewChaCha8(seedFrom(rng))))
	}
	o.setCaps(o.params())
	return o
}

func seedFrom(r *rand.Rand) (seed [32]byte) {
	for i := 0; i < len(seed); i += 8 {
		binary.LittleEndian.PutUint64(seed[i:], r.Uint64())
	}
	return seed
}

func (o *clientObfuscation) tick(now time.Time) int64 { return int64(now.Sub(o.epoch)) + 1 }

func (o *clientObfuscation) at(tick int64) time.Time { return o.epoch.Add(time.Duration(tick - 1)) }

// params returns the parameters on the current path.
func (o *clientObfuscation) params() cover.ClientParams {
	p, _, _ := o.current()
	return p
}

// current returns the parameters on the current path, the machines'
// profile and the machines that run there, from one reading of the path's
// cost: on a constrained path (Low Data Mode) a module's machines yield to
// the built-in ones.
func (o *clientObfuscation) current() (cover.ClientParams, cover.Profile, *cover.Runtime) {
	var expensive, constrained bool
	if o.cost != nil {
		expensive, constrained = o.cost()
	}
	profile, _ := cover.ClientProfile(o.level, expensive, constrained)
	machines := o.machines
	if constrained && o.builtins != nil {
		machines = o.builtins
	}
	return cover.Client(o.level, expensive, constrained), profile, machines
}

// room is how many more events the schedule accepts. The caller holds mu.
func (o *clientObfuscation) room() int { return maxScheduledCover - o.schedule.Len() }

// setCaps resets the upstream caps when the effective level changes. The
// caller holds mu, or owns o exclusively.
func (o *clientObfuscation) setCaps(p cover.ClientParams) {
	if o.capLevel == p.Level {
		return
	}
	o.capLevel = p.Level
	o.packets = cover.NewBucket(float64(p.PacketsPerSecond))
	o.bytes = cover.NewBucket(float64(p.BytesPerSecond))
}

func (o *clientObfuscation) poke() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// ownsKeepalives reports whether the obfuscation sends the keepalives itself.
// The tunnel then sets WireGuard's persistent keepalive and quic-go's
// KeepAlivePeriod to zero and sends one WireGuard keepalive after Up.
func (o *clientObfuscation) ownsKeepalives() bool { return o != nil }

// run runs the keepers and the cover scheduler until ctx ends.
func (o *clientObfuscation) run(ctx context.Context) {
	if o == nil || !o.running.CompareAndSwap(false, true) {
		return
	}
	defer o.stop()
	if o.delay != nil {
		var line sync.WaitGroup
		defer line.Wait()
		line.Go(func() { defer crash.Guard("wg/obfuscation:273"); o.delay.Run(ctx, o.clock, o.link.sendData) })
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		next := o.step(o.clock())
		timer.Reset(max(next.Sub(o.clock()), 0))
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-o.wake:
		}
	}
}

// stop credits what is left and drops the schedule once run ends.
func (o *clientObfuscation) stop() {
	if o.delay != nil {
		o.delay.Close()
	}
	o.earn(o.params())
	o.mu.Lock()
	o.schedule.Clear()
	o.mu.Unlock()
}

// holdData reports whether the level 2 delay line took a copy of payload, a
// WireGuard message, to release it later through coverLink.sendData. When it
// reports false the caller sends payload now.
func (o *clientObfuscation) holdData(payload []byte) bool {
	if o == nil || o.delay == nil || !o.running.Load() || o.params().MaxJitter == 0 {
		return false
	}
	return o.delay.Push(o.clock(), payload)
}

// sentData records a Data envelope of wire bytes carrying the WireGuard
// message msg, after it was written. msg is not retained.
func (o *clientObfuscation) sentData(wire int, msg []byte) {
	if o == nil {
		return
	}
	now := o.clock()
	t := o.tick(now)
	o.unearned.Add(uint64(max(wire, 0)))
	o.ledger.AddPayload(cover.Upstream, len(msg))
	o.ledger.Add(cover.Upstream, cover.SourceSize, wire-len(msg)-coverOverhead)
	o.lastWG.Store(t)
	// Any authenticated send also deletes wireguard-go's passive timer.
	o.passiveFrom.Store(0)
	if isWireGuardKeepalive(msg) {
		return
	}
	if isWireGuardTransport(msg) {
		o.unstretch()
		o.realData(now, t)
	}
	_, profile, machines := o.current()
	o.mu.Lock()
	o.sizes.Observe(now, len(msg))
	wake := machines.Dispatch(cover.EvRealSent, profile, now, cover.Inputs{Room: o.room()}, o.push)
	o.mu.Unlock()
	if wake {
		o.poke()
	}
}

// receivedData records an authenticated Data envelope from the relay. msg is
// not retained.
func (o *clientObfuscation) receivedData(wire int, msg []byte) {
	if o == nil {
		return
	}
	now := o.clock()
	t := o.tick(now)
	o.unearned.Add(uint64(max(wire, 0)))
	o.ledger.AddPayload(cover.Downstream, len(msg))
	o.ledger.Add(cover.Downstream, cover.SourceSize, wire-len(msg)-coverOverhead)
	o.lastWG.Store(t)
	if isWireGuardKeepalive(msg) {
		return
	}
	// wireguard-go arms its fixed 10 s passive keepalive for received data;
	// the keeper answers earlier, after a random delay.
	if isWireGuardTransport(msg) && o.passiveFrom.CompareAndSwap(0, t) && !o.passiveArmed.Load() {
		o.poke()
	}
	if isWireGuardTransport(msg) {
		o.unstretch()
		o.realData(now, t)
	}
}

// receivedCover records an authenticated Cover envelope from the relay.
func (o *clientObfuscation) receivedCover(wire int) {
	if o == nil {
		return
	}
	o.coverReceived.Add(uint64(max(wire, 0)))
	o.ledger.Add(cover.Downstream, cover.SourceCMR, wire)
}

// carrierUp reports a newly authorized carrier. reconnect is false for the
// first carrier of the tunnel and true for one that replaced a failed
// carrier; a migration or an upgrade swap is not reported.
func (o *clientObfuscation) carrierUp(reconnect bool) {
	if o == nil {
		return
	}
	_ = reconnect // Both start a connect episode, within the profile's rate limit.
	now := o.clock()
	// Before any real data, the silence the first data ends starts at the latest carrier, not at the tunnel's
	// creation: dialing and the handshake (which no longer count as real data) must not stack an after-idle episode
	// on the connect one. (lastReal is 1, the epoch's tick, until real data.)
	o.lastReal.CompareAndSwap(1, o.tick(now))
	_, profile, machines := o.current()
	o.mu.Lock()
	o.startupUntil = now.Add(cover.StartupPeriod)
	machines.Dispatch(cover.EvCarrierUp, profile, now, cover.Inputs{Room: o.room()}, o.push)
	o.mu.Unlock()
	o.poke()
}

// flowStarted reports a new inner flow; innerRTT is 0 when unknown.
func (o *clientObfuscation) flowStarted(innerRTT time.Duration) {
	if o == nil {
		return
	}
	now := o.clock()
	_, profile, machines := o.current()
	srtt := o.link.stats().srtt
	o.mu.Lock()
	scheduled := machines.Dispatch(cover.EvFlowStart, profile, now,
		cover.Inputs{Room: o.room(), SRTT: srtt, InnerRTT: innerRTT}, o.push)
	o.mu.Unlock()
	if scheduled {
		o.poke()
	}
}

// dataLedger returns the tunnel's per-source report of non-payload bytes, or
// nil at level 0.
func (o *clientObfuscation) dataLedger() *cover.Ledger {
	if o == nil {
		return nil
	}
	return &o.ledger
}

// coverBytes returns the cover envelope bytes sent and received so far.
func (o *clientObfuscation) coverBytes() (sent, received uint64) {
	if o == nil {
		return 0, 0
	}
	return o.coverSent.Load(), o.coverReceived.Load()
}

// realData raises EvIdleEnd when real data follows a long enough silence:
// the built-in FRONT machine starts an after-idle episode. Real data is inner
// transport data with content (isWireGuardTransport): handshakes and
// keepalives neither end the silence nor raise the event, so wireguard-go's
// ~120 s rekey does not start a cover episode locked to its own cadence
// (decision (b)).
func (o *clientObfuscation) realData(now time.Time, t int64) {
	silence := time.Duration(t - o.lastReal.Swap(t))
	if silence < cover.IdleEventFloor {
		return
	}
	_, profile, machines := o.current()
	o.mu.Lock()
	woke := machines.Dispatch(cover.EvIdleEnd, profile, now, cover.Inputs{Room: o.room(), Silence: silence}, o.push)
	o.mu.Unlock()
	if woke {
		o.poke()
	}
}

// unstretch returns keeper delays drawn from the idle range to today's ranges on the first inner packet (transport
// data with content: never a handshake, so wireguard-go's ~120 s rekey does not end an idle ramp, R4), and wakes
// the loop so the next deadline follows them.
func (o *clientObfuscation) unstretch() {
	if !o.stretched.Load() {
		return
	}
	o.mu.Lock()
	o.resetRampLocked()
	o.mu.Unlock()
	// A health probe waiting for the idle keeper (alignedKeeper) goes now: traffic is back, and a dead carrier must
	// be found at once, not after the idle keeper's silence (review).
	select {
	case o.keeperFired <- struct{}{}:
	default:
	}
	o.poke()
}

// resetRampLocked ends the idle-keeper ramp and redraws today's delays. o.mu is held.
func (o *clientObfuscation) resetRampLocked() {
	o.stretched.Store(false)
	o.aligned.Store(false)
	o.idleFrom, o.ramp, o.quicOff = 0, 0, false
	o.wgDelay, o.quicDelay = cover.WGKeepalive(o.rng), cover.QUICKeeper(o.rng)
}

// alignedKeeper returns, while the idle keepers are past their ramp (the WireGuard keepalive is the single keeper),
// a channel signalled when the keeper next sends; nil otherwise, and always with the switch off. The health monitor
// waits for it so that its probe shares the keeper's radio wake (DESIGN19 COST-5a follow-up, option a).
func (o *clientObfuscation) alignedKeeper() <-chan struct{} {
	if o == nil || !o.aligned.Load() {
		return nil
	}
	select { // a signal from before this wait is stale
	case <-o.keeperFired:
	default:
	}
	return o.keeperFired
}

// rampDraw draws a keeper silence for the idle-keeper ramp at fraction frac (0: today's range lo–hi, 1: the idle
// range).
func (o *clientObfuscation) rampDraw(lo, hi time.Duration, frac float64) time.Duration {
	at := func(from, to time.Duration) time.Duration { return from + time.Duration(float64(to-from)*frac) }
	return cover.Uniform(o.rng, at(lo, cover.IdleKeeperMin), at(hi, cover.IdleKeeperMax))
}

// earn folds the real bytes seen so far into the budget.
func (o *clientObfuscation) earn(p cover.ClientParams) {
	if n := o.unearned.Swap(0); n > 0 {
		o.state.Earn(p, n)
	}
}

// step does whatever is due at now and returns the next deadline.
func (o *clientObfuscation) step(now time.Time) time.Time {
	p, profile, machines := o.current()
	o.keepers(now)
	o.sendDue(now, p, profile, machines)
	return o.deadline(profile, machines)
}

// keepers runs the WireGuard keeper, its passive pre-emption and, on
// HTTPS/3, the QUIC keeper.
func (o *clientObfuscation) keepers(now time.Time) {
	t := o.tick(now)
	kind := o.link.carrier()
	activity := o.link.lastActivity()

	on := idleKeepers.Load()
	idle := on && o.link.innerIdle()

	o.mu.Lock()
	switch {
	case idle && o.idleFrom == 0:
		o.idleFrom, o.ramp = t, cover.Uniform(o.rng, o.rampMin, o.rampMax)
		o.stretched.Store(true)
		o.ramps.Add(1)
	case !on && o.stretched.Load():
		o.resetRampLocked() // The switch was turned off.
	}
	frac := 0.0
	if o.idleFrom != 0 && o.ramp > 0 {
		frac = min(float64(t-o.idleFrom)/float64(o.ramp), 1)
	}
	o.quicOff = frac >= 1
	o.aligned.Store(o.quicOff)
	fireWG := time.Duration(t-max(o.lastWG.Load(), o.wgAttempt)) >= o.wgDelay
	if fireWG {
		o.wgAttempt = t
		o.wgDelay = cover.WGKeepalive(o.rng)
		if o.idleFrom != 0 {
			o.wgDelay = o.rampDraw(cover.WGKeepaliveMin, cover.WGKeepaliveMax, frac)
		}
	}
	// Clear the flag before reading passiveFrom, so a receive that sets it
	// afterwards either is seen here or wakes the loop.
	o.passiveArmed.Store(false)
	firePassive := false
	if pending := o.passiveFrom.Load(); pending != 0 {
		if pending != o.passiveFor {
			o.passiveFor, o.passiveDelay = pending, cover.WGPassive(o.rng)
		}
		if time.Duration(t-pending) >= o.passiveDelay {
			firePassive = o.passiveFrom.CompareAndSwap(pending, 0)
		} else {
			o.passiveArmed.Store(true)
		}
	}
	quicDataLen := 0
	if !o.quicOff && now.Sub(laterOf(activity, o.quicAttempt)) >= o.quicDelay {
		o.quicAttempt = now
		o.quicDelay = cover.QUICKeeper(o.rng)
		if o.idleFrom != 0 {
			o.quicDelay = o.rampDraw(cover.QUICKeeperMin, cover.QUICKeeperMax, frac)
		}
		if kind == CarrierHTTPS3 {
			quicDataLen = cover.SmallDataLen(o.rng)
		}
	}
	o.mu.Unlock()

	if fireWG || firePassive {
		if fireWG {
			censusSend("keeper-wg")
		} else {
			censusSend("keeper-passive")
		}
		o.link.keepalive()
		if o.aligned.Load() {
			select {
			case o.keeperFired <- struct{}{}:
			default:
			}
		}
	}
	if quicDataLen > 0 {
		// Keepers are exempt from the budget, the caps and congestion
		// gating: they replace quic-go's PING.
		censusSend("keeper-quic")
		if wire, ok := o.link.sendCover(cover.PlainBody(), quicDataLen); ok {
			o.coverSent.Add(uint64(wire))
			o.ledger.Add(cover.Upstream, cover.SourceKeeper, wire)
		}
	}
}

// sendDue sends the gap filler's dummy and the scheduled cover that is due,
// within the budget, the caps and the pacing, unless the carrier is
// congested.
func (o *clientObfuscation) sendDue(now time.Time, p cover.ClientParams, profile cover.Profile, machines *cover.Runtime) {
	relay := o.link.relayCoverLevel()
	o.mu.Lock()
	o.setCaps(p)
	burst, gap := p.MicroBurst, cover.BurstSpacing
	if relay == cover.Off {
		burst = min(burst, cover.OldRelayMicroBurst)
	}
	if now.Before(o.startupUntil) {
		burst, gap = 1, cover.StartupGap(o.rng)
	}
	// A due machine timer (the gap filler of 强) schedules its dummy now; it
	// is paced like any other cover.
	machines.Dispatch(cover.EvTimer, profile, now, cover.Inputs{Room: o.room()}, o.push)
	events := o.schedule.Due(now, burst, gap)
	o.mu.Unlock()
	// The raw UDP carrier cannot negotiate cover: it gets the keepers only.
	if len(events) == 0 || o.link.carrier() == CarrierUDP {
		return
	}
	// Congestion signals are read only when cover is due.
	st := o.link.stats()
	if st.queued || cover.Congested(st.srtt, st.minRTT) {
		return
	}
	maxData := o.link.maxDataLen()
	if maxData < 1 {
		return
	}
	o.earn(p)
	bound := maxData + coverOverhead
	for _, e := range events {
		// Charge the largest envelope the carrier sends, then refund the
		// difference, so the budget is never overdrawn.
		if !o.state.Take(p, bound) {
			continue
		}
		o.mu.Lock()
		dataLen := cover.DataLen(o.rng, e.Class, &o.sizes, now, maxData)
		capped := dataLen > 0 && o.packets.Allow(now, 1) && o.bytes.Allow(now, float64(dataLen+coverOverhead))
		o.mu.Unlock()
		if !capped {
			o.state.Refund(p, bound)
			continue
		}
		body, requested := cover.PlainBody(), 0
		if e.Request.Count > 0 && relay != cover.Off {
			if requested = o.state.TakeRequest(p, e.Request.Count); requested > 0 {
				req := e.Request
				req.Count = requested
				body = req.Body()
			}
		}
		censusSend("cover")
		wire, ok := o.link.sendCover(body, dataLen)
		if !ok {
			o.state.Refund(p, bound+requested*cover.RequestCost)
			continue
		}
		o.state.Refund(p, bound-min(wire, bound))
		o.coverSent.Add(uint64(wire))
		source := cover.SourceCMR
		if machines != o.builtins && o.moduleCover {
			source = cover.SourceMachines
		}
		o.ledger.Add(cover.Upstream, source, wire)
	}
}

// deadline returns when the loop must run next.
func (o *clientObfuscation) deadline(profile cover.Profile, machines *cover.Runtime) time.Time {
	activity := o.link.lastActivity()
	o.mu.Lock()
	defer o.mu.Unlock()
	next := o.at(max(o.lastWG.Load(), o.wgAttempt)).Add(o.wgDelay)
	earliest := func(t time.Time, ok bool) {
		if ok && t.Before(next) {
			next = t
		}
	}
	if o.passiveArmed.Load() {
		earliest(o.at(o.passiveFor).Add(o.passiveDelay), true)
	}
	earliest(laterOf(activity, o.quicAttempt).Add(o.quicDelay), !o.quicOff)
	if o.idleFrom != 0 && !o.quicOff {
		earliest(o.at(o.idleFrom).Add(o.ramp), true) // the ramp's end switches the QUIC keeper off
	}
	earliest(machines.Deadline(profile))
	earliest(o.schedule.Next())
	return next
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// isWireGuardTransport reports whether msg is WireGuard transport data with
// content.
func isWireGuardTransport(msg []byte) bool {
	return len(msg) > 32 && binary.LittleEndian.Uint32(msg[:4]) == 4
}

// The cover-machine module (WP-KINDS): a client set that replaces the
// built-in machines in tunnels opened while 新掩护机器（实验性） is on.
var (
	moduleCoverSet     atomic.Pointer[cover.Set]
	moduleCoverEnabled atomic.Bool
)

// UseCoverMachines makes set, a valid client set, the module's machines;
// nil restores the built-in ones. It changes tunnels opened afterwards.
func UseCoverMachines(set *cover.Set) {
	if set == nil || set.Side != cover.SideClient || set.Validate() != nil {
		moduleCoverSet.Store(nil)
		return
	}
	moduleCoverSet.Store(set)
}

// EnableCoverMachines turns the experimental switch for module machines on
// or off for tunnels opened afterwards. It is off by default: the built-in
// machines v1 run.
func EnableCoverMachines(on bool) { moduleCoverEnabled.Store(on) }

// currentCoverMachines returns the module's set when the switch is on, else
// nil (the built-in machines).
func currentCoverMachines() *cover.Set {
	if !moduleCoverEnabled.Load() {
		return nil
	}
	return moduleCoverSet.Load()
}
