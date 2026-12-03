package wg

import (
	"errors"

	"github.com/yujielab/cuven-vpn/core/pathclass"
	"math"
	"sync/atomic"
	"time"
)

// ThrottleParams are the tunable parameters of the throttle controller
// (carriers_throttle.go): the payload of the throttle module (core/modules),
// which checks them against its fixed ranges before they reach a tunnel.
// DefaultThrottleParams are the built-in values.
type ThrottleParams struct {
	// SuspectLoss is the loss ratio, in either direction, of a suspect
	// window.
	SuspectLoss float64
	// Window is the length of one assessment window.
	Window time.Duration
	// Dwell is how long the controller waits after a carrier change or a
	// remedy before it acts again.
	Dwell time.Duration
	// Trial is how long a TCP A/B carries the traffic on TCP.
	Trial time.Duration
	// TrialGain is how much faster TCP must be to stay after an A/B.
	TrialGain float64
	// VerdictBase is the life of a first verdict; VerdictMax caps the
	// doubling of repeated verdicts.
	VerdictBase time.Duration
	VerdictMax  time.Duration
	// MinPackets is how many packets a window needs in a direction before
	// its loss counts, and a TCP A/B before it records a verdict.
	MinPackets uint64
	// ShapedDelay: a window is shaped when SRTT ≥ max(2·MinRTT, MinRTT +
	// ShapedDelay).
	ShapedDelay time.Duration
	// MinLost (DESIGN12 TR1, throttle module BoundsVersion 2) is the number
	// of lost packets a window needs, besides MinPackets, before its loss
	// counts; 0 keeps today's rule.
	MinLost uint64
	// Plan (DESIGN12 U8) is the remedy table: the first-remedy order and the
	// return delay per belief cell. Carried and checked only: the controller
	// does not read it until U8 lands (W4, through WP-HOP's arbiter), and
	// keeps today's order (DefaultRemedyOrder) until then. It is never
	// mutated once built.
	Plan *RemedyPlan
	// Classifier (DESIGN12 U3, throttle module BoundsVersion 2, EXP) is the
	// monotone suspect score over the window sketch. It never acts here: the
	// throttle shadow runs it as its candidate (inside the loss band, beside
	// the rule) and counts how it compares with the A/B outcomes.
	Classifier *pathclass.Classifier
}

// Remedy is one action of the throttle controller's fixed action set.
type Remedy string

// The fixed action set of DESIGN12 U8. A plan orders a subset; "nothing" is
// an empty order.
const (
	RemedyPort Remedy = "port" // a new source port (QUIC migration)
	RemedyHop  Remedy = "hop"  // a new relay endpoint (DESIGN15 I8, when negotiated)
	RemedyTCP  Remedy = "tcp"  // a TCP A/B (自动 only)
)

// PathClass is a belief class of the path (DESIGN12 U3's five classes and
// "unknown", the rule's answer when no class has the margin).
type PathClass string

// Path classes.
const (
	ClassUnknown PathClass = "unknown"
	ClassClean   PathClass = "clean" // includes app-limited
	ClassQueue   PathClass = "queue" // a standing queue: a shaper or bloat
	ClassPoliced PathClass = "policed"
	ClassLossy   PathClass = "lossy" // random loss, not a policer
	ClassHeld    PathClass = "held"  // a held or cut flow
)

// GainLevel is the TCP-gain belief of a cell: whether TCP is expected to be
// at least the trial gain faster (high), not (low), or either (any).
type GainLevel string

// Gain levels.
const (
	GainAny  GainLevel = "any"
	GainLow  GainLevel = "low"
	GainHigh GainLevel = "high"
)

// RemedyCell is one belief cell of a plan.
type RemedyCell struct {
	Class PathClass
	Gain  GainLevel
	// Order is the remedies to try, first first; empty means none.
	Order []Remedy
	// Return is how long a TCP verdict of this cell lasts before QUIC is
	// tried again; 0 keeps the verdict life (VerdictBase, doubling up to
	// VerdictMax). A non-zero value lies within [VerdictBase, VerdictMax].
	Return time.Duration
}

// RemedyPlan is a remedy table (DESIGN12 U8), solved offline and shipped in
// the throttle module; the device only looks cells up.
type RemedyPlan struct {
	Cells []RemedyCell
}

// MaxPlanCells bounds a plan: six classes times three gain levels.
const MaxPlanCells = 18

// DefaultRemedyOrder is today's order, the built-in plan: a new source port
// only for a window suspect for its loss, then the TCP A/B.
func DefaultRemedyOrder(loss bool) []Remedy {
	if loss {
		return []Remedy{RemedyPort, RemedyTCP}
	}
	return []Remedy{RemedyTCP}
}

// Lookup returns the plan's cell for class and gain: the exact cell, else the
// class's "any" cell. ok is false when the plan has neither, and the caller
// keeps today's order.
func (p *RemedyPlan) Lookup(class PathClass, gain GainLevel) (RemedyCell, bool) {
	if p == nil {
		return RemedyCell{}, false
	}
	var fallback *RemedyCell
	for i := range p.Cells {
		c := &p.Cells[i]
		if c.Class != class {
			continue
		}
		if c.Gain == gain {
			return *c, true
		}
		if c.Gain == GainAny {
			fallback = c
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return RemedyCell{}, false
}

// check enforces the plan's fixed bounds against the verdict range of the
// parameters it ships with: known classes, gains and remedies, each cell
// once, each remedy at most once per cell, no remedy at all on a clean path
// (DESIGN12 U8: no added action on clean cells), and return delays inside
// [verdictBase, verdictMax].
func (p *RemedyPlan) check(verdictBase, verdictMax time.Duration) error {
	if len(p.Cells) == 0 || len(p.Cells) > MaxPlanCells {
		return errors.New("plan: cell count")
	}
	seen := map[[2]string]bool{}
	for _, c := range p.Cells {
		switch c.Class {
		case ClassUnknown, ClassClean, ClassQueue, ClassPoliced, ClassLossy, ClassHeld:
		default:
			return errors.New("plan: unknown class")
		}
		switch c.Gain {
		case GainAny, GainLow, GainHigh:
		default:
			return errors.New("plan: unknown gain level")
		}
		key := [2]string{string(c.Class), string(c.Gain)}
		if seen[key] {
			return errors.New("plan: duplicate cell")
		}
		seen[key] = true
		if c.Class == ClassClean && len(c.Order) > 0 {
			return errors.New("plan: a remedy on a clean path")
		}
		used := map[Remedy]bool{}
		for _, r := range c.Order {
			switch r {
			case RemedyPort, RemedyHop, RemedyTCP:
			default:
				return errors.New("plan: unknown remedy")
			}
			if used[r] {
				return errors.New("plan: remedy repeated")
			}
			used[r] = true
		}
		if c.Return != 0 && (c.Return < verdictBase || c.Return > verdictMax) {
			return errors.New("plan: return delay outside the verdict range")
		}
	}
	return nil
}

// CheckPlan checks p.Plan, if any, against p's verdict range (see
// RemedyPlan.check).
func (p ThrottleParams) CheckPlan() error {
	if p.Plan == nil {
		return nil
	}
	return p.Plan.check(p.VerdictBase, p.VerdictMax)
}

// DefaultThrottleParams returns the built-in throttle parameters.
func DefaultThrottleParams() ThrottleParams {
	return ThrottleParams{
		SuspectLoss: defaultHealth.suspectLoss,
		Window:      defaultHealth.throttleWindow,
		Dwell:       defaultHealth.switchDwell,
		Trial:       defaultHealth.trialWindow,
		TrialGain:   defaultHealth.trialGain,
		VerdictBase: defaultHealth.verdictBase,
		VerdictMax:  defaultHealth.verdictMax,
		MinPackets:  defaultHealth.minPackets,
		ShapedDelay: defaultHealth.shapedDelay,
	}
}

// sane rejects parameters the controller cannot work with. The module
// system's ranges are much narrower; this only keeps the controller's own
// invariants.
func (p ThrottleParams) sane() error {
	positive := p.Window > 0 && p.Dwell > 0 && p.Trial > 0 && p.VerdictBase > 0 && p.ShapedDelay > 0 && p.MinPackets > 0
	if !positive || !(p.SuspectLoss > 0 && p.SuspectLoss < 1) || !(p.TrialGain >= 1) ||
		math.IsInf(p.TrialGain, 0) || p.VerdictMax < p.VerdictBase {
		return errors.New("invalid throttle parameters")
	}
	return p.CheckPlan()
}

// withThrottle returns h with the throttle controller's parameters from p.
func (h healthConfig) withThrottle(p ThrottleParams) healthConfig {
	h.suspectLoss = p.SuspectLoss
	h.throttleWindow = p.Window
	h.switchDwell = p.Dwell
	h.trialWindow = p.Trial
	h.trialGain = p.TrialGain
	h.verdictBase = p.VerdictBase
	h.verdictMax = p.VerdictMax
	h.minPackets = p.MinPackets
	h.minLost = p.MinLost
	h.shapedDelay = p.ShapedDelay
	return h
}

// activeThrottle is the process default that UseThrottle sets.
var activeThrottle atomic.Pointer[ThrottleParams]

// UseThrottle sets the throttle parameters of tunnels opened from now on
// whose Config.Throttle is nil; nil restores DefaultThrottleParams. The
// module registry calls it when the active throttle module changes; a tunnel
// that is already open keeps its parameters.
func UseThrottle(p *ThrottleParams) {
	if p == nil {
		activeThrottle.Store(nil)
		return
	}
	copied := *p
	activeThrottle.Store(&copied)
}

// CurrentThrottleParams returns the parameters a tunnel opened now without
// Config.Throttle uses: those UseThrottle set, or DefaultThrottleParams.
func CurrentThrottleParams() ThrottleParams {
	if p := activeThrottle.Load(); p != nil {
		return *p
	}
	return DefaultThrottleParams()
}

// throttleHealth applies cfg.Throttle, or else the parameters UseThrottle
// set, to health.
func (c Config) throttleHealth(health healthConfig) (healthConfig, error) {
	p := c.Throttle
	if p == nil {
		p = activeThrottle.Load()
	}
	if p == nil {
		return health, nil
	}
	if err := p.sane(); err != nil {
		return health, err
	}
	return health.withThrottle(*p), nil
}

// WindowSample is the counters of one assessment window on the QUIC carrier,
// for evaluating ThrottleParams without a tunnel (the throttle module's
// cases). The counts are the window's deltas; SRTT and MinRTT are the values
// at its end.
type WindowSample struct {
	PacketsSent, PacketsLost        uint64
	PacketsReceived, PacketsMissing uint64
	Bytes                           uint64
	SRTT, MinRTT                    time.Duration
	Elapsed                         time.Duration
}

// WindowVerdict is how the throttle controller reads a window. Suspect
// windows make a suspicion; Loss marks a window suspect for its loss, the
// only evidence on which the controller moves QUIC to a new source port. Rate
// is the bytes per second on the wire.
type WindowVerdict struct {
	Suspect, Loss bool
	Rate          float64
}

// AssessWindow assesses one QUIC window with p exactly as the controller
// does.
func AssessWindow(p ThrottleParams, s WindowSample) WindowVerdict {
	h := defaultHealth.withThrottle(p)
	after := carrierStats{
		srtt: s.SRTT, minRTT: s.MinRTT,
		packetsSent: s.PacketsSent, packetsLost: s.PacketsLost,
		packetsReceived: s.PacketsReceived, packetsMissing: s.PacketsMissing,
		bytesSent: s.Bytes,
	}
	a := h.assess(CarrierHTTPS3, carrierStats{}, after, s.Elapsed)
	return WindowVerdict{Suspect: a.suspect, Loss: a.loss, Rate: a.rate}
}
