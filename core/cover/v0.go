package cover

import (
	"math"
	"math/rand/v2"
	"slices"
	"time"
)

// The cover engine v0: FRONT episodes, flow blunting and adaptive gap filling as Go code, exactly as they ran
// before the Cuven Machine Runtime (stages 4–11). The engines no longer call them: the built-in machines v1
// (builtin_v1.go) replace them and are checked against them (TestBuiltinMatchesReference) next to the recorded
// golden traces in wg and cuventransport. They stay exported for offline tools that model today's cover
// (shaping/train WithCover).
//
// Deprecated: the tunnel's cover is the machine runtime; use BuiltinClient, BuiltinRelay and Simulate.

// Offsets draws n offsets from a Rayleigh distribution of scale w (mode at
// w), drops those beyond 4w (probability e^-8 each) and returns the rest in
// ascending order. This is the timing of one FRONT episode.
func Offsets(r *rand.Rand, n int, w time.Duration) []time.Duration {
	if n <= 0 || w <= 0 {
		return nil
	}
	offsets := make([]time.Duration, 0, n)
	for range n {
		t := time.Duration(float64(w) * math.Sqrt(-2*math.Log1p(-r.Float64())))
		if t <= 4*w {
			offsets = append(offsets, t)
		}
	}
	slices.Sort(offsets)
	return offsets
}

// EpisodeClass draws a class for a client episode dummy: 50 % real, 25 %
// large, 25 % small.
func EpisodeClass(r *rand.Rand) Class {
	switch n := r.IntN(4); {
	case n < 2:
		return ClassReal
	case n == 2:
		return ClassLarge
	default:
		return ClassSmall
	}
}

// BluntClass draws a class for a flow-blunting dummy: ClientHello-sized or
// small, half each.
func BluntClass(r *rand.Rand) Class {
	if r.IntN(2) == 0 {
		return ClassHello
	}
	return ClassSmall
}

// AGFState is the state of the adaptive gap filler.
type AGFState uint8

const (
	AGFIdle AGFState = iota
	AGFBurst
	AGFGap
)

// agfBins is the number of histogram bins: [1,2) [2,4) … [256,512) ms and ∞.
const (
	agfBins     = 10
	agfInfinity = agfBins - 1
)

// Initial token histograms (O §6.4).
var (
	agfBurstTokens = [agfBins]int{8, 8, 6, 4, 2, 1, 0, 0, 0, 10}
	agfGapTokens   = [agfBins]int{0, 1, 2, 4, 6, 6, 4, 2, 1, 12}
)

// AGF is the adaptive gap filler of one sending direction (强 only), a
// WTF-PAD-style state machine on the timeline of envelopes as they leave.
// A real packet moves it to Burst and draws a timeout from the burst
// histogram; when the timeout passes before the next real packet a dummy is
// due, the machine moves to Gap and draws from the gap histogram; drawing
// the infinity bin returns it to Idle. Real packets remove the token of the
// gap they fill, dummies the token they were drawn from, and a histogram
// whose finite bins are empty is refilled. It is not safe for concurrent use.
type AGF struct {
	state    AGFState
	tokens   [2][agfBins]int // AGFBurst-1, AGFGap-1.
	last     time.Time       // Previous packet, real or dummy.
	deadline time.Time       // Zero while no dummy is pending.
	drawn    int             // Bin of the pending timeout.
}

// NewAGF returns an idle gap filler with full histograms.
func NewAGF() *AGF {
	return &AGF{tokens: [2][agfBins]int{agfBurstTokens, agfGapTokens}}
}

// State returns the current state.
func (a *AGF) State() AGFState { return a.state }

// Tokens returns the token counts of the burst or gap histogram.
func (a *AGF) Tokens(s AGFState) [agfBins]int {
	if s == AGFIdle {
		return [agfBins]int{}
	}
	return a.tokens[s-1]
}

// Deadline returns when a dummy is due.
func (a *AGF) Deadline() (time.Time, bool) {
	return a.deadline, !a.deadline.IsZero()
}

// Real records a real packet sent at now.
func (a *AGF) Real(r *rand.Rand, now time.Time) {
	if a.state != AGFIdle && !a.last.IsZero() {
		a.remove(a.state, agfBin(now.Sub(a.last)))
	}
	a.last = now
	a.state = AGFBurst
	a.draw(r, now)
}

// Fire reports whether a dummy is due at now; when it is, the caller sends
// one and the machine moves to Gap.
func (a *AGF) Fire(r *rand.Rand, now time.Time) bool {
	if a.deadline.IsZero() || now.Before(a.deadline) {
		return false
	}
	a.remove(a.state, a.drawn)
	a.last = now
	a.state = AGFGap
	a.draw(r, now)
	return true
}

func (a *AGF) remove(s AGFState, bin int) {
	if s == AGFIdle || bin < 0 || bin >= agfInfinity {
		return
	}
	h := &a.tokens[s-1]
	if h[bin] > 0 {
		h[bin]--
	}
	for _, n := range h[:agfInfinity] {
		if n > 0 {
			return
		}
	}
	if s == AGFBurst {
		*h = agfBurstTokens
	} else {
		*h = agfGapTokens
	}
}

func (a *AGF) draw(r *rand.Rand, now time.Time) {
	h := &a.tokens[a.state-1]
	total := 0
	for _, n := range h {
		total += n
	}
	pick := r.IntN(total)
	bin := 0
	for ; bin < agfBins; bin++ {
		if pick < h[bin] {
			break
		}
		pick -= h[bin]
	}
	if bin >= agfInfinity {
		a.state, a.deadline, a.drawn = AGFIdle, time.Time{}, -1
		return
	}
	lo := time.Duration(1<<bin) * time.Millisecond
	a.drawn = bin
	a.deadline = now.Add(Uniform(r, lo, 2*lo-1))
}

// agfBin returns the bin of a gap; gaps below 1 ms count as the first bin.
func agfBin(gap time.Duration) int {
	ms := gap / time.Millisecond
	bin := 0
	for ms >= 2 && bin < agfInfinity {
		ms >>= 1
		bin++
	}
	return bin
}

// FlowLimiter decides which new inner flows are blunted: each with the
// level's probability, at most BluntPerSecond per second. The zero value is
// ready. It is not safe for concurrent use.
type FlowLimiter struct {
	second time.Time
	count  int
}

// Admit reports whether the flow that started at now is blunted.
func (f *FlowLimiter) Admit(r *rand.Rand, now time.Time, p ClientParams) bool {
	if p.Level == Off || p.BluntPerSecond <= 0 {
		return false
	}
	if p.BluntProbability < 1 && r.Float64() >= p.BluntProbability {
		return false
	}
	if f.second.IsZero() || now.Sub(f.second) >= time.Second {
		f.second, f.count = now, 0
	}
	if f.count >= p.BluntPerSecond {
		return false
	}
	f.count++
	return true
}

// Blunt is the cover around one new inner flow: Up upstream dummies of
// ClientHello or ACK size within UpWindow, and a downstream request timed to
// land on the server's first flight.
type Blunt struct {
	Up       int
	UpWindow time.Duration
	Request  Request
}

// PlanBlunt draws the cover for one blunted flow. srtt is the carrier's
// smoothed RTT and innerRTT the measured SYN to SYN-ACK time; either may be
// 0 when unknown.
func PlanBlunt(r *rand.Rand, p ClientParams, srtt, innerRTT time.Duration) Blunt {
	if srtt <= 0 {
		srtt = DefaultSRTT
	}
	b := Blunt{
		Up:       UniformInt(r, p.BluntUpMin, p.BluntUpMax),
		UpWindow: 2 * srtt,
		Request: Request{
			Count: UniformInt(r, p.BluntRequestMin, p.BluntRequestMax),
			Mix:   MixLarge,
		},
	}
	if p.Level == Strong {
		if innerRTT > 0 {
			b.Request.Delay = scale(r, innerRTT, 0.5, 1.5)
		} else {
			b.Request.Delay = scale(r, srtt, 1, 2)
		}
		b.Request.Window = scale(r, max(srtt, innerRTT), 1, 3)
	} else {
		b.Request.Window = scale(r, srtt, 1, 2)
		b.Request.Delay = scale(r, srtt, 1, 2)
	}
	return b
}

// Episode is one FRONT episode: upstream dummies at Offsets from its start,
// each of class Classes[i], and the downstream request that goes with it.
type Episode struct {
	Offsets []time.Duration
	Classes []Class
	Request Request
}

// PlanEpisode draws an episode at the level's parameters.
func PlanEpisode(r *rand.Rand, p ClientParams) Episode {
	n := UniformInt(r, p.EpisodeMin, p.EpisodeMax)
	e := Episode{Offsets: Offsets(r, n, Uniform(r, p.WindowMin, p.WindowMax))}
	e.Classes = make([]Class, len(e.Offsets))
	for i := range e.Classes {
		e.Classes[i] = EpisodeClass(r)
	}
	e.Request = Request{
		Count:  UniformInt(r, p.RequestMin, p.RequestMax),
		Window: Uniform(r, p.RequestWindowMin, p.RequestWindowMax),
		Mix:    MixLarge,
	}
	return e
}

// Events turns dummies at offsets with classes, starting at t0, into
// schedule events, and attaches req (when its Count is positive): to the
// first dummy when it is due within RequestLead, else to an extra small
// request-only event at t0 + U[0, RequestLead].
func Events(r *rand.Rand, t0 time.Time, offsets []time.Duration, classes []Class, req Request) []Event {
	events := make([]Event, 0, len(offsets)+1)
	for i, offset := range offsets {
		events = append(events, Event{At: t0.Add(offset), Class: classes[i]})
	}
	if req.Count <= 0 {
		return events
	}
	if len(events) > 0 && offsets[0] <= RequestLead {
		events[0].Request = req
		return events
	}
	return append(events, Event{At: t0.Add(Uniform(r, 0, RequestLead)), Class: ClassSmall, Request: req})
}
