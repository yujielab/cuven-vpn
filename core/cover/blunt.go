package cover

import (
	"math/rand/v2"
	"time"
)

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
