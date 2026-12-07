// Package police is a policer- and bufferbloat-aware guard around a quic-go patch 19 congestion controller
// (DESIGN19 LOSSY-3 and LOSSY-4, sender side). It forwards every event to the controller it wraps unchanged and
// only ever lowers what that controller allows:
//
//   - Policer (token bucket). A policer drops packets once its bucket is empty, at a delivery rate that stays the
//     same from one loss episode to the next, and without a queue in front of the drop: the RTT around a policer's
//     losses stays near the path's minimum, where a drop-tail bottleneck shows a full queue first (Flach et al.,
//     "An Internet-Wide Analysis of Traffic Policing", SIGCOMM 2016, §3). When lossy rounds keep arriving at a
//     stable delivery rate with an uninflated RTT, the guard caps pacing just under that rate (and the window at
//     that rate times the RTT, with headroom), so the sender stops paying a loss burst every time it refills, and
//     a loss-based controller stops halving on drops it caused itself. While capped it probes gently upward on
//     loss-free rounds and recomputes the rate on the next lossy ones, so a raised policer is found again.
//   - Standing queue (bufferbloat). When the lowest RTT of round after round stays well above the path's minimum
//     while the delivery rate no longer grows, the extra bytes in flight only sit in a queue. The guard then caps
//     the window at the bandwidth-delay product (best recent delivery rate times the minimum RTT) with headroom,
//     which keeps the queue short without lowering throughput: as capacity grows, the RTT falls, the rate sample
//     grows and the cap grows with it. A queue that capping cannot drain (other senders own it) releases the cap
//     and holds it off for a while, so the guard never starves the tunnel against cross traffic.
//
// Every method runs on the connection's run loop (patch 19's contract), so the guard needs no lock. The process-wide
// switch is Enabled (SetEnabled), off by default (parked, see SetEnabled); Wrap returns the controller unchanged when it is off.
package police

import (
	"math"
	"sort"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

var (
	enabled        atomic.Bool // off by default: see SetEnabled
	policerOff     atomic.Bool
	bloatOff       atomic.Bool
	wrappedCount   atomic.Uint64
	policedCount   atomic.Uint64
	bloatCapCount  atomic.Uint64
	bloatGiveUps   atomic.Uint64
	probeRaisesCnt atomic.Uint64
)

// SetEnabled is the process-wide switch, OFF by default (parked): a quick local A/B (NewReno, advlab cells, 6 s,
// one run) showed no win. The policer detector never fired: NewReno's sawtooth at 20 Mbit/s and 80 ms gives one
// loss episode per ~5 s, so two agreeing episodes need longer flows. The bloat cap fired but measured worse on the
// 2 s-queue cell (down 16.7→15.4 Mbit/s, p99 189→338 ms; up 16.3→14.5, p99 328→687). Controllers wrapped afterwards
// read it; it does not unwrap controllers already installed.
func SetEnabled(on bool) { enabled.Store(on) }

// Enabled reports the switch.
func Enabled() bool { return enabled.Load() }

// SetPolicer and SetBloat turn the two detectors on or off separately (policer on, bloat off by default, within
// SetEnabled). They are read live.
func SetPolicer(on bool) { policerOff.Store(!on) }
func SetBloat(on bool)   { bloatOff.Store(!on) }

func init() { bloatOff.Store(true) }

// Stats are process-wide counters, for 诊断 and the lab.
type Stats struct {
	Wrapped, PolicerDetections, BloatCaps, BloatGiveUps, ProbeRaises uint64
}

// ReadStats returns the counters.
func ReadStats() Stats {
	return Stats{wrappedCount.Load(), policedCount.Load(), bloatCapCount.Load(), bloatGiveUps.Load(),
		probeRaisesCnt.Load()}
}

// Parameters. They are the guard's own starting values until the LOSSY cells set them.
const (
	histRounds = 64 // rounds kept for detection

	// Policer.
	policerMinEpisodes   = 2    // loss episodes needed, within histRounds
	policerMaxLossyShare = 3    // at most 1/3 of the kept rounds lossy: more is random loss
	policerRateSpread    = 0.15 // lossy-round rates within ±15 % of their median
	policerRTTInflation  = 1.3  // a lossy round's lowest RTT ≤ 1.3·minRTT + policerRTTSlack: no queue before the drop
	policerRTTSlack      = 5 * time.Millisecond
	policerMinLossRatio  = 0.005 // a round counts as lossy at ≥ 0.5 % of its bytes lost
	policerPaceFraction  = 0.95  // pace just under the policed rate
	policerWindowGain    = 1.5   // window cap: rate · sRTT · gain
	policerProbeAfter    = 64    // loss-free capped rounds before the cap starts to grow
	policerProbeGrowth   = 1.01  // per loss-free capped round after that
	policerReleaseRounds = 512   // loss-free capped rounds after which the policer is forgotten

	// Bloat.
	bloatInflation     = 1.5 // a round's lowest RTT ≥ 1.5·minRTT …
	bloatSlack         = 20 * time.Millisecond
	bloatRounds        = 2    // … for this many consecutive rounds
	bloatFlat          = 1.10 // and the rate grew by less than 10 % over them
	bloatWindowGain    = 1.25 // window cap: bestRate · minRTT · gain + bloatExtraPackets
	bloatExtraPackets  = 3
	bloatGiveUpRounds  = 16 // capped rounds with the queue still standing: not ours
	bloatHoldOff       = 30 * time.Second
	minWindowPackets   = 4
	paceBurstPackets   = 2 // own pacer's burst allowance
	minRateBytesPerSec = 16 << 10
)

const (
	ackRing        = 512
	rateWindowRTTs = 2
)

type ackPoint struct {
	t   time.Time
	cum int64
}

type round struct {
	rate     float64 // delivery rate, bytes/s; 0: app-limited or too short
	lossy    bool
	minRTT   time.Duration
	appLimit bool
}

// Guard wraps a controller. Use Wrap.
type Guard struct {
	inner congestion.Controller
	rtt   congestion.RTT
	mss   int
	start time.Time

	// Round tracking (a round ends when a packet sent after the round began is acknowledged).
	lastSent       int64
	roundEnd       int64
	roundStart     time.Time
	roundAcked     int64
	roundLost      int64
	roundMinRTT    time.Duration
	roundAppLimit  bool
	hist           [histRounds]round
	histN, histPos int

	// Policer state.
	policedRate float64 // 0: none
	cleanRounds int     // loss-free rounds while capped

	// Bloat state.
	bloatStreak  int
	bloatCap     int // window cap in bytes; 0: none
	bloatStuck   int
	bloatHoldTil time.Time

	// Delivery-rate samples: cumulative bytes acknowledged at each ACK event, a ring of ackRing entries; the round's
	// peak rate over a window of rateWindowRTTs min RTTs.
	cumAcked  int64
	acks      [ackRing]ackPoint
	ackN      int
	ackPos    int
	roundPeak float64

	// Own pacer, used when the guard caps pacing and the inner controller paces itself.
	nextSend time.Time
}

var debugRounds = false

// Wrap returns c guarded, or c itself when the switch is off or c is nil. The result keeps c's optional
// interfaces (SelfPacing, BypassExcluding, AppLimitedAware).
func Wrap(c congestion.Controller) congestion.Controller {
	if c == nil || !Enabled() {
		return c
	}
	if _, ok := c.(*Guard); ok {
		return c
	}
	if _, ok := c.(*SelfPacedGuard); ok {
		return c
	}
	if _, ok := c.(*bbr3.QUIC); ok {
		// Split with shield (DESIGN19 LOSSY-3): BBRv3 carries its own policer model (bbr3.PolicerModel) and bounds its
		// queue itself (inflight_hi/lo), so it is never capped twice. The guard covers NewReno and BBRv1.
		return c
	}
	wrappedCount.Add(1)
	g := &Guard{inner: c}
	if _, ok := c.(congestion.SelfPacing); ok {
		return &SelfPacedGuard{Guard: g}
	}
	return g
}

// Inner is the wrapped controller.
func (g *Guard) Inner() congestion.Controller { return g.inner }

// PolicedRate is the detected policer rate in bytes/s (0: none); WindowCap the bloat window cap (0: none).
func (g *Guard) PolicedRate() float64 { return g.policedRate }
func (g *Guard) WindowCap() int       { return g.bloatCap }

func (g *Guard) Start(s congestion.State) {
	g.rtt, g.mss, g.start = s.RTT, max(s.MaxDatagramSize, 1200), s.Now
	g.lastSent, g.roundEnd, g.roundStart = -1, -1, s.Now
	g.roundAcked, g.roundLost, g.roundMinRTT, g.roundAppLimit = 0, 0, 0, false
	g.hist, g.histN, g.histPos = [histRounds]round{}, 0, 0
	g.policedRate, g.cleanRounds = 0, 0
	g.bloatStreak, g.bloatCap, g.bloatStuck = 0, 0, 0
	g.nextSend = time.Time{}
	g.cumAcked, g.ackN, g.ackPos, g.roundPeak = 0, 0, 0, 0
	g.inner.Start(s)
}

func (g *Guard) OnPacketSent(p congestion.SentPacket) {
	if p.PacketNumber > g.lastSent {
		g.lastSent = p.PacketNumber
	}
	if g.roundEnd < 0 {
		g.roundEnd, g.roundStart = p.PacketNumber, p.Time
	}
	if rate := g.paceCap(); rate > 0 && p.AckEliciting {
		burst := time.Duration(float64(paceBurstPackets*g.mss) / rate * float64(time.Second))
		base := g.nextSend
		if floor := p.Time.Add(-burst); base.Before(floor) {
			base = floor
		}
		g.nextSend = base.Add(time.Duration(float64(p.Bytes) / rate * float64(time.Second)))
	}
	g.inner.OnPacketSent(p)
}

func (g *Guard) OnRTTUpdated() {
	if g.rtt != nil {
		if l := g.rtt.LatestRTT(); l > 0 && (g.roundMinRTT == 0 || l < g.roundMinRTT) {
			g.roundMinRTT = l
		}
	}
	g.inner.OnRTTUpdated()
}

func (g *Guard) OnCongestionEvent(pn int64, ecn bool) { g.inner.OnCongestionEvent(pn, ecn) }
func (g *Guard) OnPacketAcked(pn int64, prior int)    { g.inner.OnPacketAcked(pn, prior) }
func (g *Guard) OnSpuriousLoss(pn int64)              { g.inner.OnSpuriousLoss(pn) }
func (g *Guard) OnPTO(now time.Time)                  { g.inner.OnPTO(now) }
func (g *Guard) SetMaxDatagramSize(size int) {
	if size > 0 {
		g.mss = size
	}
	g.inner.SetMaxDatagramSize(size)
}

func (g *Guard) OnAckEvent(e congestion.AckEvent) {
	largest := int64(-1)
	for _, a := range e.Acked {
		g.roundAcked += int64(a.Bytes)
		g.cumAcked += int64(a.Bytes)
		if a.PacketNumber > largest {
			largest = a.PacketNumber
		}
	}
	for _, l := range e.Lost {
		if !l.NoCongestion {
			g.roundLost += int64(l.Bytes)
		}
	}
	if len(e.Acked) > 0 {
		g.sampleRate(e.Time)
	}
	g.inner.OnAckEvent(e)
	if g.roundEnd >= 0 && largest >= g.roundEnd && e.Time.Sub(g.roundStart) >= max(g.minRTT(), time.Millisecond) {
		g.endRound(e.Time)
	}
}

// OnAppLimited forwards the signal and marks the round app-limited.
func (g *Guard) OnAppLimited(bytesInFlight int) {
	g.roundAppLimit = true
	if a, ok := g.inner.(congestion.AppLimitedAware); ok {
		a.OnAppLimited(bytesInFlight)
	}
}

// ExcludesBypass forwards the inner controller's answer.
func (g *Guard) ExcludesBypass() bool {
	if b, ok := g.inner.(congestion.BypassExcluding); ok {
		return b.ExcludesBypass()
	}
	return false
}

// sampleRate records the ACK event and updates the round's peak delivery rate over the last rateWindowRTTs min RTTs.
func (g *Guard) sampleRate(now time.Time) {
	g.acks[g.ackPos] = ackPoint{now, g.cumAcked}
	g.ackPos = (g.ackPos + 1) % ackRing
	if g.ackN < ackRing {
		g.ackN++
	}
	mr := g.minRTT()
	if mr <= 0 {
		return
	}
	from := now.Add(-rateWindowRTTs * mr)
	var base ackPoint
	found := false
	for i := 1; i <= g.ackN; i++ {
		p := g.acks[(g.ackPos-i+ackRing)%ackRing]
		if p.t.Before(from) {
			base, found = p, true
			break
		}
	}
	if !found {
		return // less than a window of history
	}
	if el := now.Sub(base.t); el > 0 {
		if r := float64(g.cumAcked-base.cum) / el.Seconds(); r > g.roundPeak {
			g.roundPeak = r
		}
	}
}

func (g *Guard) minRTT() time.Duration {
	if g.rtt == nil {
		return 0
	}
	return g.rtt.MinRTT()
}

func (g *Guard) srtt() time.Duration {
	if g.rtt == nil {
		return 0
	}
	return g.rtt.SmoothedRTT()
}

func (g *Guard) endRound(now time.Time) {
	r := round{lossy: false, minRTT: g.roundMinRTT, appLimit: g.roundAppLimit}
	total := g.roundAcked + g.roundLost
	r.rate = g.roundPeak
	if total > 0 && g.roundLost > 0 && float64(g.roundLost) >= policerMinLossRatio*float64(total) {
		r.lossy = true
	}
	if debugRounds {
		println("police round", int(r.rate*8/1e6*100), r.lossy, g.roundLost, total, r.minRTT/time.Millisecond, g.minRTT()/time.Millisecond, r.appLimit)
	}
	g.hist[g.histPos] = r
	g.histPos = (g.histPos + 1) % histRounds
	if g.histN < histRounds {
		g.histN++
	}
	g.roundEnd, g.roundStart = g.lastSent+1, now
	g.roundAcked, g.roundLost, g.roundMinRTT, g.roundAppLimit, g.roundPeak = 0, 0, 0, false, 0

	if !policerOff.Load() {
		g.judgePolicer(r)
	} else {
		g.policedRate = 0
	}
	if !bloatOff.Load() {
		g.judgeBloat(r, now)
	} else {
		g.bloatCap = 0
	}
}

// judgePolicer looks for loss episodes (runs of lossy rounds between loss-free ones) at a stable delivery rate with
// no queue before the drop. Loss in most rounds is random loss, not a policer, and is left alone.
func (g *Guard) judgePolicer(last round) {
	mr := g.minRTT()
	if g.policedRate > 0 {
		if last.lossy {
			g.cleanRounds = 0
		} else {
			g.cleanRounds++
			if g.cleanRounds > policerReleaseRounds {
				g.policedRate, g.cleanRounds = 0, 0
				return
			}
			if g.cleanRounds > policerProbeAfter {
				g.policedRate *= policerProbeGrowth
				probeRaisesCnt.Add(1)
			}
		}
	}
	if !last.lossy || mr <= 0 {
		return
	}
	var rates []float64
	lossyRounds := 0
	limit := time.Duration(float64(mr)*policerRTTInflation) + policerRTTSlack
	inEpisode, epRate, epOK := false, 0.0, false
	flush := func() {
		if inEpisode && epOK && epRate > 0 {
			rates = append(rates, epRate)
		}
		inEpisode, epRate, epOK = false, 0, false
	}
	for i := 0; i < g.histN; i++ {
		r := g.hist[(g.histPos-g.histN+i+histRounds)%histRounds]
		if !r.lossy {
			flush()
			continue
		}
		lossyRounds++
		if !inEpisode {
			inEpisode, epOK = true, true
		}
		// An episode's rate is its best round's; any round with a queue before the drop makes it a bottleneck's.
		epRate = max(epRate, r.rate)
		if r.minRTT > 0 && r.minRTT > limit {
			epOK = false
		}
	}
	flush()
	if len(rates) < policerMinEpisodes || lossyRounds*policerMaxLossyShare > g.histN {
		return
	}
	// The newest episodes must agree within policerRateSpread of their median.
	rates = rates[max(0, len(rates)-4):]
	sorted := append([]float64(nil), rates...)
	sort.Float64s(sorted)
	med := sorted[len(sorted)/2]
	in := 0
	for _, v := range rates {
		if math.Abs(v-med) <= policerRateSpread*med {
			in++
		}
	}
	if in < policerMinEpisodes {
		return
	}
	if g.policedRate == 0 {
		policedCount.Add(1)
	}
	g.policedRate, g.cleanRounds = max(med, minRateBytesPerSec), 0
}

// judgeBloat caps the window at the BDP while a standing queue does not move.
func (g *Guard) judgeBloat(last round, now time.Time) {
	mr := g.minRTT()
	if mr <= 0 || last.minRTT <= 0 || now.Before(g.bloatHoldTil) {
		g.bloatStreak = 0
		if now.Before(g.bloatHoldTil) {
			g.bloatCap = 0
		}
		return
	}
	inflated := last.minRTT >= time.Duration(float64(mr)*bloatInflation) && last.minRTT >= mr+bloatSlack
	best := g.bestRate()
	if g.bloatCap > 0 {
		// Re-size the cap from the best recent rate; give up if the queue stands although we are capped.
		if best > 0 {
			g.bloatCap = g.bdpCap(best, mr)
		}
		if inflated {
			g.bloatStuck++
			if g.bloatStuck >= bloatGiveUpRounds {
				g.bloatCap, g.bloatStuck, g.bloatStreak = 0, 0, 0
				g.bloatHoldTil = now.Add(bloatHoldOff)
				bloatGiveUps.Add(1)
			}
		} else {
			g.bloatStuck = 0
		}
		return
	}
	if !inflated {
		g.bloatStreak = 0
		return
	}
	g.bloatStreak++
	if g.bloatStreak < bloatRounds || best <= 0 {
		return
	}
	// Flat: the newest bloatRounds rates grew by less than bloatFlat.
	lo, hi := math.Inf(1), 0.0
	for i := 1; i <= bloatRounds && i <= g.histN; i++ {
		r := g.hist[(g.histPos-i+histRounds)%histRounds]
		if r.rate <= 0 {
			continue
		}
		lo, hi = min(lo, r.rate), max(hi, r.rate)
	}
	if hi == 0 || hi > lo*bloatFlat {
		return
	}
	g.bloatCap, g.bloatStuck = g.bdpCap(best, mr), 0
	bloatCapCount.Add(1)
}

func (g *Guard) bestRate() float64 {
	best := 0.0
	for i := 0; i < g.histN; i++ {
		if r := g.hist[i]; r.rate > best {
			best = r.rate
		}
	}
	return best
}

func (g *Guard) bdpCap(rate float64, mr time.Duration) int {
	c := int(rate*mr.Seconds()*bloatWindowGain) + bloatExtraPackets*g.mss
	return max(c, minWindowPackets*g.mss)
}

// paceCap is the guard's pacing cap in bytes/s (0: none).
func (g *Guard) paceCap() float64 {
	if g.policedRate <= 0 {
		return 0
	}
	return g.policedRate * policerPaceFraction
}

// windowCap is the guard's window cap in bytes (0: none).
func (g *Guard) windowCap() int {
	c := g.bloatCap
	if g.policedRate > 0 {
		rtt := g.srtt()
		if rtt <= 0 {
			rtt = g.minRTT()
		}
		if rtt > 0 {
			p := max(int(g.policedRate*rtt.Seconds()*policerWindowGain), minWindowPackets*g.mss)
			if c == 0 || p < c {
				c = p
			}
		}
	}
	return c
}

func (g *Guard) Window() int {
	w := g.inner.Window()
	if c := g.windowCap(); c > 0 && c < w {
		return c
	}
	return w
}

func (g *Guard) CanSend(inFlight int) bool {
	if c := g.windowCap(); c > 0 && inFlight >= c {
		return false
	}
	return g.inner.CanSend(inFlight)
}

func (g *Guard) PacingRate() float64 {
	r := g.inner.PacingRate()
	if c := g.paceCap(); c > 0 && (c < r || math.IsInf(r, 1)) {
		return c
	}
	return r
}

// SelfPacedGuard is the guard around a controller that paces itself (congestion.SelfPacing, such as patch 19's
// NewReno and BBRv1): while it caps pacing, its own pacer runs on top of the inner one.
type SelfPacedGuard struct{ *Guard }

func (s *SelfPacedGuard) TimeUntilSend() time.Time {
	t := s.inner.(congestion.SelfPacing).TimeUntilSend()
	if s.paceCap() > 0 && s.nextSend.After(t) {
		return s.nextSend
	}
	return t
}

func (s *SelfPacedGuard) HasPacingBudget(now time.Time) bool {
	if !s.inner.(congestion.SelfPacing).HasPacingBudget(now) {
		return false
	}
	return s.paceCap() <= 0 || !now.Before(s.nextSend)
}

var (
	_ congestion.Controller      = (*Guard)(nil)
	_ congestion.AppLimitedAware = (*Guard)(nil)
	_ congestion.BypassExcluding = (*Guard)(nil)
	_ congestion.SelfPacing      = (*SelfPacedGuard)(nil)
)
