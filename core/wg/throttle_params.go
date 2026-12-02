package wg

import (
	"errors"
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
	return nil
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
