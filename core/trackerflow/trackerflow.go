// Package trackerflow is DESIGN12 U9b: a count-only recogniser of tracker-shaped flows to names that are not in the
// tracker catalogue, on the shield's per-flow sketch (core/shield FlowObserver, ROADMAP16 decision 24). It never
// blocks and never sees a name or an address: only the session-keyed hashes and integers the shield hands over.
// It counts, per category, flows a Scorer calls tracker-shaped: 「疑似未列出的追踪连接 N（估计，未拦截）」.
//
// Memory is fixed: 256 open-flow slots and a 256-entry cadence table of keyed name hashes. An entry lives at most
// ten minutes after the last flow event that touched it, plus at most a minute (an eager sweep once per second of
// the shield's clock while flows arrive, and the caller's Sweep at least once a minute when they do not), and
// everything is cleared with the session. With no scorer (the feature off) nothing is stored at all. Nothing is persisted, nothing goes to Stats beyond the per-category counts.
//
// Status: 实验性, off by default and forced by no mode. The learned scorer (a tinynn model, module trackerflow) is
// not built yet: it needs core/tinynn (N1) and Lab traces for its display gate (leave-service-out precision ≥ 0.99
// and false counts per hour at a realistic base rate). BeaconRule is DESIGN13 C7(b)'s rule baseline, the rule a
// model must beat under DESIGN12 rule R.
package trackerflow

import (
	"math/bits"
	"sync"

	"github.com/yujielab/cuven-vpn/core/shield"
)

// Sizes of the fixed tables.
const (
	openSlots    = 256
	cadenceSlots = 256
	cadenceAge   = 10 * 60 * 1000 // milliseconds
	// Categories mirror the catalogue's: 广告, 统计分析, 归因, 指纹与数据平台.
	Categories = 4
)

// Category indices.
const (
	CatAds = iota
	CatAnalytics
	CatAttribution
	CatFingerprint
)

// maxGaps bounds the gaps a cadence entry accumulates, so the integer sums cannot overflow: gaps are at most
// cadenceAge (6·10^5 ms), so 255 · 255 · (6·10^5)² · 16 < 2^64.
const maxGaps = 255

// Inputs is the integer feature vector of one closed flow (≤ 64 inputs, DESIGN12 §3.3).
const Inputs = 16

// Features is what a Scorer sees: integers only, log2-bucketed where a raw size would identify more than its shape.
type Features struct {
	Proto, End                uint8
	Hello, FirstUp, FirstDown uint8 // log2 buckets of bytes
	Up, Down                  uint8 // log2 buckets of payload bytes
	UpPackets, DownPackets    uint8 // log2 buckets
	Exchanges                 uint8 // saturating at 255
	Duration                  uint8 // log2 bucket of milliseconds
	RatioUpDown               int8  // log2(up) - log2(down), clamped to ±16
	Repeats                   uint8 // flows to the same name in the cadence window, saturating
	Regularity                uint8 // 0..15: how evenly spaced those flows are (15 = perfectly periodic)
	ShortPerMinute            uint8 // short flows (≤ 3 exchanges, ≤ 2 s) in the last minute, saturating
	NameFeatures              uint8 // how many hashed name features the verdict carried
	NameFeatureIndex          [shield.MaxNameFeatures]uint16
}

// Vector returns the dense inputs in a fixed order.
func (f *Features) Vector() [Inputs]int32 {
	return [Inputs]int32{int32(f.Proto), int32(f.End), int32(f.Hello), int32(f.FirstUp), int32(f.FirstDown),
		int32(f.Up), int32(f.Down), int32(f.UpPackets), int32(f.DownPackets), int32(f.Exchanges), int32(f.Duration),
		int32(f.RatioUpDown), int32(f.Repeats), int32(f.Regularity), int32(f.ShortPerMinute), int32(f.NameFeatures)}
}

// Scorer decides whether a closed flow looks like a tracker and which category. It must not allocate or block.
type Scorer interface {
	Score(f *Features) (category int, tracker bool)
}

type openFlow struct {
	flow, name   uint64
	at           uint32
	hello        uint32
	featureCount uint8
	features     [shield.MaxNameFeatures]uint16
	used         bool
}

type cadence struct {
	name        uint64
	first, last uint32
	count, gaps uint32
	// sumSq of the gaps' deviation from the mean, in a running form: we keep the sum of gaps and of squared gaps.
	sumGap, sumGapSq uint64
}

// Recognizer is a shield.FlowObserver. The zero value is unusable; use New.
type Recognizer struct {
	mu        sync.Mutex
	scorer    Scorer
	open      [openSlots]openFlow
	cadence   [cadenceSlots]cadence
	short     [60]uint16 // short flows per second of the last minute, ring by second
	shortPos  uint32     // the ring's current second
	shortLast uint32     // the clock (milliseconds) the ring was last advanced at
	shortAcc  uint32     // milliseconds not yet a whole second
	shortSeen bool
	counts    [Categories]uint64
	scored    uint64
	// clock is the latest shield time seen (forward only: a close reported with an earlier time never moves it
	// back); clockSet says one was seen. lastSweep is the clock of the last sweep; swept says one happened.
	clock     uint32
	clockSet  bool
	lastSweep uint32
	swept     bool
	// features is the scratch vector handed to the scorer (under mu), so scoring never allocates.
	features Features
}

// New returns a recognizer that counts with scorer. A nil scorer counts nothing (the feature is off).
func New(scorer Scorer) *Recognizer { return &Recognizer{scorer: scorer} }

var _ shield.FlowObserver = (*Recognizer)(nil)

// FlowVerdict remembers an unlisted, forwarded flow until it closes.
func (r *Recognizer) FlowVerdict(v *shield.FlowVerdict) {
	// Off (no scorer): keep nothing at all, not even keyed hashes.
	if r.scorer == nil || v.Service != 0 || v.Decision != shield.Passed || v.Name == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advance(v.AtMillis)
	r.sweep()
	// A slot holds one open flow; a second flow hashing to the same slot replaces it, and the first is then never
	// scored (an undercount, never a wrong count).
	slot := &r.open[v.Flow%openSlots]
	*slot = openFlow{flow: v.Flow, name: v.Name, at: v.AtMillis, hello: v.HelloBytes, featureCount: min(v.FeatureCount, shield.MaxNameFeatures), features: v.Features, used: true}
}

// FlowClosed scores a remembered flow and counts it when the scorer calls it tracker-shaped.
func (r *Recognizer) FlowClosed(c *shield.FlowClose) {
	if r.scorer == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	slot := &r.open[c.Flow%openSlots]
	if !slot.used || slot.flow != c.Flow || slot.name != c.Name {
		return
	}
	o := *slot
	*slot = openFlow{}
	// Cadence and the short-flow ring run on close times, the order the shield reports flows in. The clock is the
	// shield's uint32 milliseconds; every difference below is taken modulo 2^32, so it survives the wrap at ~49 days.
	end := o.at + c.DurationMillis
	r.advance(end)
	r.sweep()
	repeats, regularity := r.observeName(o.name, end)
	short := c.Exchanges <= 3 && c.DurationMillis <= 2000
	perMinute := r.observeShort(end, short)
	r.features = Features{
		Proto: uint8(c.Proto), End: uint8(c.End),
		Hello: log2(uint64(o.hello)), FirstUp: log2(uint64(c.FirstUpBytes)), FirstDown: log2(uint64(c.FirstDownBytes)),
		Up: log2(c.UpBytes), Down: log2(c.DownBytes), UpPackets: log2(uint64(c.UpPackets)), DownPackets: log2(uint64(c.DownPackets)),
		Exchanges: uint8(min(c.Exchanges, 255)), Duration: log2(uint64(c.DurationMillis)),
		RatioUpDown: int8(max(-16, min(16, int(log2(c.UpBytes))-int(log2(c.DownBytes))))),
		Repeats:     repeats, Regularity: regularity, ShortPerMinute: perMinute,
		NameFeatures: o.featureCount, NameFeatureIndex: o.features,
	}
	r.scored++
	if cat, tracker := r.scorer.Score(&r.features); tracker && cat >= 0 && cat < Categories {
		r.counts[cat]++
	}
}

// Sweep forgets what has aged out by the shield time nowMillis (the same clock as FlowVerdict.AtMillis). Flow events
// sweep as they arrive; an idle session has none, so the caller sweeps at least once a minute (H-N12-1) to keep the
// promise that a keyed hash lives at most ten minutes (and a minute) after the last flow event that touched it.
func (r *Recognizer) Sweep(nowMillis uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advance(nowMillis)
	r.sweep()
}

// advance moves the recognizer's clock forward to t. A t at most cadenceAge earlier (a close reported after newer
// verdicts: FlowClosed reports a flow's last-packet time) leaves it; a t further from it either way is a jump (a
// long sleep, or more than 2^31 ms, which modulo 2^32 reads as "earlier") and becomes the clock, so the clock can
// never stall. Differences are modulo 2^32 (the wrap at ~49 days).
func (r *Recognizer) advance(t uint32) {
	if d := int32(t - r.clock); !r.clockSet || d > 0 || d < -cadenceAge {
		r.clock, r.clockSet = t, true
	}
}

// sweep forgets, at most once per second of the recognizer's clock, every cadence entry whose last flow is more
// than cadenceAge before the clock and every open flow whose verdict is: the keyed hashes live at most ten minutes
// after the last flow event that touched them, whatever other traffic does. An entry later than the clock (an
// out-of-order close) is never erased.
func (r *Recognizer) sweep() {
	now := r.clock
	if d := int32(now - r.lastSweep); r.swept && d >= 0 && d < 1000 {
		return
	}
	r.swept, r.lastSweep = true, now
	for i := range r.cadence {
		if e := &r.cadence[i]; e.count != 0 && aged(now, e.last) {
			*e = cadence{}
		}
	}
	for i := range r.open {
		if o := &r.open[i]; o.used && aged(now, o.at) {
			*o = openFlow{}
		}
	}
}

// aged reports whether an entry last touched at t is to be forgotten at now: more than cadenceAge before it, or more
// than cadenceAge after it (only a jump of the clock leaves an entry so far "ahead").
func aged(now, t uint32) bool {
	d := int32(now - t)
	return d > cadenceAge || d < -cadenceAge
}

// observeName records a flow to name closing at time at in the cadence table and returns how many flows to it the
// current window holds and how regular their spacing is (0..15). A window lasts at most cadenceAge from its first
// flow; an entry idle for cadenceAge, or older, starts a new window. A flow reported out of order (earlier than the
// last) counts as a repeat without a gap.
func (r *Recognizer) observeName(name uint64, at uint32) (uint8, uint8) {
	e := &r.cadence[name%cadenceSlots]
	since := int64(int32(at - e.last))
	sinceFirst := int64(int32(at - e.first))
	if e.name != name || e.count == 0 || sinceFirst > cadenceAge || sinceFirst < -cadenceAge || since > cadenceAge {
		*e = cadence{name: name, first: at, last: at, count: 1}
		return 1, 0
	}
	if e.count < 255 {
		e.count++
	}
	if since > 0 {
		e.last = at
		if e.gaps < maxGaps {
			gap := uint64(since)
			e.sumGap += gap
			e.sumGapSq += gap * gap
			e.gaps++
		}
	}
	gaps := uint64(e.gaps)
	if gaps < 2 || e.sumGap == 0 {
		return uint8(e.count), 0
	}
	// Coefficient of variation of the gaps: var/mean² = (n·Σg² − (Σg)²) / (Σg)². 0 is perfectly periodic.
	sum := e.sumGap
	var num uint64
	if gaps*e.sumGapSq > sum*sum {
		num = gaps*e.sumGapSq - sum*sum
	}
	cv16 := num * 16 / (sum * sum) // 16 × CV², integer
	return uint8(e.count), uint8(15 - min(cv16, 15))
}

// observeShort advances the per-second ring to nowMillis and counts a short flow; it returns the short flows of
// the last minute. A clock that steps back advances nothing.
func (r *Recognizer) observeShort(nowMillis uint32, short bool) uint8 {
	if !r.shortSeen {
		r.shortSeen, r.shortLast = true, nowMillis
	}
	if d := int32(nowMillis - r.shortLast); d > 0 {
		r.shortLast = nowMillis
		r.shortAcc += uint32(d)
		steps := r.shortAcc / 1000
		r.shortAcc %= 1000
		for i := uint32(0); i < min(steps, 60); i++ {
			r.shortPos = (r.shortPos + 1) % 60
			r.short[r.shortPos] = 0
		}
	}
	if short && r.short[r.shortPos] < 0xffff {
		r.short[r.shortPos]++
	}
	total := 0
	for _, n := range r.short {
		total += int(n)
	}
	return uint8(min(total, 255))
}

// Counts returns the per-category counts of this session and how many flows were scored.
func (r *Recognizer) Counts() (counts [Categories]uint64, scored uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts, r.scored
}

// Clear forgets everything: open flows, cadence, counts (「清除」 and session end).
func (r *Recognizer) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.open = [openSlots]openFlow{}
	r.cadence = [cadenceSlots]cadence{}
	r.short = [60]uint16{}
	r.shortPos, r.shortLast, r.shortAcc, r.shortSeen = 0, 0, 0, false
	r.lastSweep, r.swept, r.clock, r.clockSet = 0, false, 0, false
	r.counts, r.scored = [Categories]uint64{}, 0
	r.features = Features{}
}

func log2(v uint64) uint8 { return uint8(bits.Len64(v)) }

// BeaconRule is DESIGN13 C7(b)'s rule baseline: a server flight of at most 2 KiB, a client sending at least as much
// as the server, at most 3 exchanges after the handshake, and a name contacted at least three times at a regular
// cadence in the window. It calls such flows analytics.
type BeaconRule struct{}

// Score implements Scorer.
func (BeaconRule) Score(f *Features) (int, bool) {
	return CatAnalytics, f.Down <= 11 && f.RatioUpDown >= 0 && f.Exchanges <= 3 && f.Repeats >= 3 && f.Regularity >= 12
}
