package fec

import (
	"math"
	"time"
)

// The loss controller (DESIGN19 LOSSY-1; handoff/shield-lossy1.md is the specification, the simulation in
// core/internal/fec/sim runs this code):
//
//   - the egress judges every sequence number once (LossJudge): received (a first copy, not a retransmission) or
//     lost (still missing a reorder window after the gap was seen; a late arrival inside that window is not a loss),
//     and reports the two running totals (lost, judged) every 50 ms on the reverse path, as wrapping u32s;
//   - the ingress (Controller) keeps the reports covering the last DownWindow judged sequence numbers and steps up at
//     once, to the highest level whose lower neighbour's ceiling the loss over the last UpWindow of them is
//     confidently past (the Wilson 99 % lower bound);
//   - it steps down only after Dwell at the current level, and on evidence too: to the lowest level whose ceiling the
//     loss over the most recent min(seqs since the level was entered, DownWindow) is confidently under 70 % of (the
//     Wilson 99 % upper bound), so a few losses near a band's edge never flap the level and a long lossy spell does
//     not hold the level after it ends.

// Level is one step of the schedule: while the measured loss is under MaxLoss, Repairs follow every Step sources
// (Step 0: off).
type Level struct {
	MaxLoss       float64
	Step, Repairs int
}

// DefaultLevels: off below 0.1 %, then 6.25, 12.5, 25 and 37.5 % repair overhead.
var DefaultLevels = []Level{
	{0.001, 0, 0},
	{0.015, 32, 2},
	{0.04, 16, 2},
	{0.08, 8, 2},
	{1, 8, 3},
}

// ConstrainedLevels are DefaultLevels with the off band up to 0.3 %: Low Data Mode (NWPath.isConstrained). Same
// shapes, so a switch between the tables keeps the level index.
var ConstrainedLevels = []Level{
	{0.003, 0, 0},
	{0.015, 32, 2},
	{0.04, 16, 2},
	{0.08, 8, 2},
	{1, 8, 3},
}

// PushLevels (Solomon push, OFF after a quick A/B: at 3 % loss, n=1, 0.57/0.61 against 0.59/0.65 Mbit/s with about
// twice the repairs and no more recovered): denser schedules for 1–10 % random and bursty loss. With the 32-source sliding
// window, a burst stays covered by every repair sent while it is in the window. (32,2) gives a 4-packet burst (the
// Gilbert-Elliott cell's mean) only 2 repairs; (16,2) gives about 4, and the higher levels more. Overhead is 12.5,
// 25, 37.5 and 50 %, within the decoder's budget (0.5 repairs and kept rows per source at most). Repair starts at
// 0.1 % as before, and each level hands over earlier.
var PushLevels = false

var pushDefaultLevels = []Level{
	{0.001, 0, 0},
	{0.01, 16, 2},
	{0.03, 8, 2},
	{0.06, 8, 3},
	{1, 4, 2},
}

var pushConstrainedLevels = []Level{
	{0.003, 0, 0},
	{0.01, 16, 2},
	{0.03, 8, 2},
	{0.06, 8, 3},
	{1, 4, 2},
}

func init() {
	if PushLevels {
		DefaultLevels, ConstrainedLevels = pushDefaultLevels, pushConstrainedLevels
	}
}

const (
	// UpWindow and DownWindow are the step-up's and the step-down's windows, in judged sequence numbers.
	UpWindow   = 2048
	DownWindow = 16384
	// Dwell is the least time at a level before it steps down.
	Dwell = 3 * time.Second
	// maxReports bounds the reports kept (a slow stream reports few sequence numbers each time): the windows then
	// cover fewer sequence numbers, which only makes the bounds wider (stepping later).
	maxReports = 1024
	wilsonZ    = 2.576 // 99 %
)

type lossTotals struct{ lost, judged uint64 }

// Controller picks the repair level from the egress's loss reports. Not safe for concurrent use.
type Controller struct {
	constrained bool
	level       int
	levelSince  time.Duration
	levelMark   lossTotals // the totals when the level was entered
	started     bool
	last        [2]uint32    // the last report's raw totals (lost, judged)
	total       lossTotals   // the totals unwrapped
	reports     []lossTotals // covering the last DownWindow judged seqs, oldest first
	// table, when set (SetTable), replaces DefaultLevels and ConstrainedLevels for this controller.
	table []Level
	// Switches counts level changes.
	Switches uint64
}

// NewController returns a controller at level 0 (off), entered at now.
func NewController(constrained bool, now time.Duration) *Controller {
	return &Controller{constrained: constrained, levelSince: now}
}

// Levels returns the table in use.
func (c *Controller) Levels() []Level {
	if c.table != nil {
		return c.table
	}
	if c.constrained {
		return ConstrainedLevels
	}
	return DefaultLevels
}

// Level returns the current level's index and schedule.
func (c *Controller) Level() (int, Level) { return c.level, c.Levels()[c.level] }

// SetTable gives this controller its own level table in place of DefaultLevels and ConstrainedLevels (Cuven Rome's
// udpfec; Solomon sets none). The first level must be off (Step 0) and MaxLoss must rise to 1. The level index is
// kept within the new table. It reports false, changing nothing, for an invalid table.
func (c *Controller) SetTable(levels []Level) bool {
	if len(levels) == 0 || levels[0].Step != 0 || levels[len(levels)-1].MaxLoss < 1 {
		return false
	}
	for i, l := range levels {
		if i > 0 && (l.MaxLoss <= levels[i-1].MaxLoss || l.Step < 1 || l.Repairs < 1 || l.Step > MaxWindow ||
			l.Repairs > 16) {
			return false
		}
	}
	c.table = append([]Level(nil), levels...)
	c.level = min(c.level, len(levels)-1)
	return true
}

// Seed raises the level at once to the one loss, an estimate from outside the reports, calls for (Cuven Rome's udpfec:
// its gate's measure of its own connection's loss when it turns FEC on, so repairs start before the peer's reports
// have judged enough sequence numbers). It never lowers the level; later reports adapt it as usual. It reports
// whether the level changed.
func (c *Controller) Seed(loss float64, now time.Duration) bool {
	levels := c.Levels()
	want := c.level
	for j := len(levels) - 1; j > c.level; j-- {
		if loss >= levels[j-1].MaxLoss {
			want = j
			break
		}
	}
	if want == c.level {
		return false
	}
	c.level, c.levelSince, c.levelMark = want, now, c.total
	c.Switches++
	return true
}

// SetConstrained swaps the table (Low Data Mode changed): the level index is kept, the dwell and the level's start
// are not reset; the next report re-evaluates.
func (c *Controller) SetConstrained(on bool) { c.constrained = on }

// Report takes the egress's running totals (wrapping u32s) at now and reports whether the level changed. The first
// report is the baseline. A report
// older than or equal to the last one (lost or reordered on the way) is ignored, as is one that judged more than
// 2^31 sequence numbers since the last.
func (c *Controller) Report(lost, judged uint32, now time.Duration) bool {
	if c.started {
		dj := int32(judged - c.last[1])
		if dj <= 0 {
			return false
		}
		dl := int64(int32(lost - c.last[0]))
		dl = max(0, min(dl, int64(dj))) // never more lost than judged, never negative
		c.total.judged += uint64(dj)
		c.total.lost += uint64(dl)
	} else {
		// The first report is the baseline (the egress's totals may start anywhere, wrapping): the counts start here.
		c.started, c.last = true, [2]uint32{lost, judged}
		return false
	}
	c.last = [2]uint32{lost, judged}
	return c.adapt(now)
}

func (c *Controller) adapt(now time.Duration) bool {
	t := c.total
	c.reports = append(c.reports, t)
	for len(c.reports) > 1 && (t.judged-c.reports[1].judged >= DownWindow || len(c.reports) > maxReports) {
		c.reports = c.reports[1:]
	}
	// back returns the newest report at least n judged seqs before this one (the zero totals while there is none).
	back := func(n uint64) lossTotals {
		for i := len(c.reports) - 1; i >= 0; i-- {
			if t.judged-c.reports[i].judged >= n {
				return c.reports[i]
			}
		}
		if len(c.reports) == maxReports { // the ring dropped older reports: its oldest is all there is
			return c.reports[0]
		}
		return lossTotals{}
	}
	from := back(UpWindow)
	if t.judged == from.judged {
		return false
	}
	levels := c.Levels()
	lo := WilsonLower(t.lost-from.lost, t.judged-from.judged)
	want := c.level
	for j := len(levels) - 1; j > c.level; j-- {
		if lo >= levels[j-1].MaxLoss {
			want = j
			break
		}
	}
	if want == c.level && now-c.levelSince >= Dwell && t.judged > c.levelMark.judged {
		base := back(DownWindow) // the most recent DownWindow seqs, or since the level was entered if fewer
		if base.judged < c.levelMark.judged {
			base = c.levelMark
		}
		hi := WilsonUpper(t.lost-base.lost, t.judged-base.judged)
		for j := range c.level {
			if hi < 0.7*levels[j].MaxLoss {
				want = j
				break
			}
		}
	}
	if want == c.level {
		return false
	}
	c.level, c.levelSince, c.levelMark = want, now, t
	c.Switches++
	return true
}

// WilsonLower and WilsonUpper are the Wilson score interval's bounds (99 %) for k of n.
func WilsonLower(k, n uint64) float64 {
	c, d, s := wilson(k, n)
	return max(0, (c-d)/s)
}

func WilsonUpper(k, n uint64) float64 {
	c, d, s := wilson(k, n)
	return min(1, (c+d)/s)
}

func wilson(k, n uint64) (c, d, s float64) {
	p, z, fn := float64(k)/float64(n), wilsonZ, float64(n)
	c = p + z*z/(2*fn)
	d = z * math.Sqrt(p*(1-p)/fn+z*z/(4*fn*fn))
	return c, d, 1 + z*z/fn
}

// MaxPendingGaps bounds the gaps a LossJudge holds: a forward jump past it (an outage, or a peer's garbage) counts at
// most this many sequence numbers as lost.
const MaxPendingGaps = 4096

type pendingGap struct {
	seq     uint32
	since   time.Duration
	arrived bool
}

// LossJudge is the egress's half: it judges every sequence number of one direction once and keeps the running totals
// the reports carry. Not safe for concurrent use.
type LossJudge struct {
	window      time.Duration
	started     bool
	highest     uint32
	pending     []pendingGap // gaps waiting out the reorder window, in seq order
	lost, total uint32       // wrapping running totals
}

// NewLossJudge returns a judge whose reorder window is window (NackDelay: 10 ms).
func NewLossJudge(window time.Duration) *LossJudge { return &LossJudge{window: window} }

// Arrive records a SeqData with seq at now; firstCopy is false for an ARQ retransmission (which never undoes a
// loss and is not judged again).
func (j *LossJudge) Arrive(seq uint32, firstCopy bool, now time.Duration) {
	if !j.started {
		j.started, j.highest = true, seq
		if firstCopy {
			j.total++
		}
		return
	}
	if d := int32(seq - j.highest); d > 0 {
		gaps := uint32(d) - 1
		if gaps > MaxPendingGaps { // an outage or garbage: bounded
			j.lost += gaps - MaxPendingGaps
			j.total += gaps - MaxPendingGaps
			gaps = MaxPendingGaps
		}
		for g := seq - gaps; g != seq; g++ {
			if len(j.pending) >= MaxPendingGaps {
				j.judgeOldest() // the oldest goes now: lost unless it arrived
			}
			j.pending = append(j.pending, pendingGap{seq: g, since: now})
		}
		j.highest = seq
		if firstCopy {
			j.total++
		}
		return
	}
	if !firstCopy || len(j.pending) == 0 {
		return
	}
	// Late: find its gap (pending is in seq order, oldest first).
	base := j.pending[0].seq
	off := seq - base
	if int32(off) < 0 {
		return // already judged
	}
	lo, hi := 0, len(j.pending)
	for lo < hi {
		m := (lo + hi) / 2
		if j.pending[m].seq-base < off {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo < len(j.pending) && j.pending[lo].seq == seq {
		j.pending[lo].arrived = true
	}
}

// Judge judges the gaps whose reorder window has passed at now.
func (j *LossJudge) Judge(now time.Duration) { j.JudgeFunc(now, nil) }

// JudgeFunc is Judge, calling fn (when not nil) with each gap judged and whether it was lost.
func (j *LossJudge) JudgeFunc(now time.Duration, fn func(seq uint32, lost bool)) {
	for len(j.pending) > 0 && now-j.pending[0].since >= j.window {
		g := j.pending[0]
		j.judgeOldest()
		if fn != nil {
			fn(g.seq, !g.arrived)
		}
	}
}

// Pending returns how many gaps wait out the reorder window.
func (j *LossJudge) Pending() int { return len(j.pending) }

// Next returns the seq after the newest seen (0 before any).
func (j *LossJudge) Next() uint32 {
	if !j.started {
		return 0
	}
	return j.highest + 1
}

func (j *LossJudge) judgeOldest() {
	g := j.pending[0]
	j.pending = j.pending[1:]
	if len(j.pending) == 0 {
		j.pending = j.pending[:0:0] // let the backing array go
	}
	j.total++
	if !g.arrived {
		j.lost++
	}
}

// Totals returns the running totals for a report: lost and judged, wrapping.
func (j *LossJudge) Totals() (lost, judged uint32) { return j.lost, j.total }
