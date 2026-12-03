package pathclass

import (
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"time"
)

// U8 (DESIGN12): remedy planning over mechanisms. Which remedy first, and when to return to QUIC, is solved offline
// per belief cell (the window class and the TCP-gain estimate) over a library of throttling mechanisms in a fluid
// model of the controller's timeline; the device only looks the cell up (wg.RemedyPlan). The action set is fixed
// (a new source port, a new relay endpoint, a TCP A/B, or nothing), so is everything else the controller does:
// dwell, one A/B per verdict period, mode semantics and the SPEC11 ranges.
//
// Honest scope: the library's weights and gains are design assumptions (RESEARCH7's mechanisms), and the fluid model
// is not yet calibrated against the Sim or the real-time harness. The plan is EXP: it ships only in a signed throttle
// module, the controller reads it only once WP-HOP's arbiter takes the order from it (W4), and the built-in stays
// today's order.

// Remedy names, as wg.Remedy spells them.
const (
	RemedyPort = "port"
	RemedyHop  = "hop"
	RemedyTCP  = "tcp"
)

// Gain levels of a belief cell, as wg.GainLevel spells them.
const (
	GainAny  = "any"
	GainLow  = "low"
	GainHigh = "high"
)

// Mechanism is one throttling (or non-throttling) mechanism of the scenario library.
type Mechanism struct {
	Name string
	// Weight is its share of the library.
	Weight float64
	// Class is what the window rule sees; Gain whether TCP is expected faster (the TCP-gain estimate's answer).
	Class Class
	Gain  string
	// PortCures and HopCures: a new source port, or a new relay endpoint, ends the throttling.
	PortCures, HopCures bool
	// TCPGain is TCP's rate over throttled QUIC's while the mechanism lasts (below 1: TCP is slower).
	TCPGain float64
	// Lasts is how long the mechanism lasts from the start (0: the whole horizon).
	Lasts time.Duration
}

// Library is the built-in scenario library: RESEARCH7's mechanisms with their parameters spread, weighted towards
// what an owner on a throttling carrier meets. Weights within a class are what the solver conditions on.
func Library() []Mechanism {
	return []Mechanism{
		{Name: "per-flow policer", Weight: 3, Class: Policed, Gain: GainHigh, PortCures: true, HopCures: true, TCPGain: 3},
		{Name: "per-IP UDP policer", Weight: 3, Class: Policed, Gain: GainHigh, HopCures: true, TCPGain: 4},
		{Name: "UDP-only policer, all endpoints", Weight: 2, Class: Policed, Gain: GainHigh, TCPGain: 4},
		{Name: "evening peak policer", Weight: 2, Class: Policed, Gain: GainHigh, PortCures: true, TCPGain: 2.5, Lasts: 40 * time.Minute},
		{Name: "volume-triggered cut", Weight: 1, Class: Policed, Gain: GainHigh, HopCures: true, TCPGain: 6, Lasts: 20 * time.Minute},
		{Name: "shaper", Weight: 2, Class: Queue, Gain: GainLow, TCPGain: 1.0},
		{Name: "bloated access link", Weight: 4, Class: Queue, Gain: GainLow, TCPGain: 0.9},
		{Name: "UDP shaper", Weight: 1, Class: Queue, Gain: GainHigh, TCPGain: 2},
		{Name: "random loss", Weight: 3, Class: Lossy, Gain: GainLow, TCPGain: 0.7},
		{Name: "lossy policer", Weight: 1, Class: Lossy, Gain: GainHigh, PortCures: true, TCPGain: 2},
	}
}

// Timeline is the fluid model's constants: the controller's built-in durations (wg healthConfig).
type Timeline struct {
	Horizon, Detect, Dwell, Trial, VerdictBase, VerdictMax time.Duration
	// TrialGain is the gain a TCP A/B needs to keep TCP.
	TrialGain float64
	// Switch is the cost of one carrier change, in seconds on a slower carrier.
	Switch time.Duration
	// HopAvailable says the relay grants endpoint hopping (D15-I8); without it a hop is skipped at no cost.
	HopAvailable bool
}

// DefaultTimeline is the built-in controller over one hour.
func DefaultTimeline() Timeline {
	return Timeline{Horizon: time.Hour, Detect: 20 * time.Second, Dwell: time.Minute, Trial: 15 * time.Second,
		VerdictBase: 5 * time.Minute, VerdictMax: 2 * time.Hour, TrialGain: 1.5, Switch: 2 * time.Second}
}

// Choice is one cell's plan: the remedies in order and the return delay (0: the verdict life, doubling).
type Choice struct {
	Order  []string
	Return time.Duration
}

// Rates of the fluid model, as shares of clean QUIC's: throttled QUIC, and TCP (tunnelled TCP pays its overhead).
const (
	throttledRate = 0.2
	tcpCleanRate  = 0.9
)

// Cost runs the controller's timeline on a mechanism in steps of one second and returns its cost in seconds: each
// second costs the share of the better carrier's rate the tunnel's carrier falls short of, and each carrier change
// costs Switch. The controller detects throttling after Detect, applies the choice's remedies in order with Dwell
// between them, runs at most one A/B per episode (Trial seconds on TCP; TCP stays when at least TrialGain times
// faster), returns to QUIC after the return delay (0: VerdictBase, doubling to VerdictMax), and relapses to TCP
// without a new A/B when QUIC is still throttled after Detect.
func (tl Timeline) Cost(m Mechanism, c Choice) float64 {
	h := int(tl.Horizon / time.Second)
	lasts := h
	if m.Lasts > 0 {
		lasts = min(int(m.Lasts/time.Second), h)
	}
	detect, dwell, trial := int(tl.Detect/time.Second), int(tl.Dwell/time.Second), int(tl.Trial/time.Second)
	quicRate := func(s int, cured bool) float64 {
		if s < lasts && !cured {
			return throttledRate
		}
		return 1
	}
	tcpRate := func(s int) float64 {
		if s < lasts {
			return min(tcpCleanRate, throttledRate*m.TCPGain)
		}
		return tcpCleanRate
	}
	var (
		cost      float64
		onTCP     bool
		cured     bool
		suspect   int // seconds of throttled QUIC seen
		next      int // index of the next remedy
		lastAct   = -dwell
		trialEnd  = -1
		returnAt  = -1
		life      = int(c.Return / time.Second)
		doubling  = c.Return == 0
		verdict   bool // a TCP better verdict holds
		switches  int
		exhausted bool
	)
	if doubling {
		life = int(tl.VerdictBase / time.Second)
	}
	for s := 0; s < h; s++ {
		q, t := quicRate(s, cured), tcpRate(s)
		if onTCP {
			cost += 1 - t/max(q, t)
		} else {
			cost += 1 - q/max(q, t)
		}
		switch {
		case onTCP && s == trialEnd:
			if t >= tl.TrialGain*throttledRate && quicRate(s, cured) < 1 {
				verdict = true
				returnAt = s + life
			} else {
				onTCP = false
				switches++
				exhausted = true
			}
		case onTCP && s == returnAt:
			onTCP = false
			switches++
			suspect = 0
		case !onTCP && q < 1:
			suspect++
			if suspect < detect {
				break
			}
			if verdict {
				// A relapse: back to TCP without an A/B, for twice as long.
				if doubling {
					life = min(2*life, int(tl.VerdictMax/time.Second))
				}
				onTCP, switches, returnAt = true, switches+1, s+life
				break
			}
			if exhausted || s-lastAct < dwell || next >= len(c.Order) {
				break
			}
			r := c.Order[next]
			next++
			lastAct = s
			switch r {
			case RemedyPort:
				cured = m.PortCures
			case RemedyHop:
				if tl.HopAvailable {
					switches++
					cured = m.HopCures
				}
			case RemedyTCP:
				onTCP, switches, trialEnd = true, switches+1, s+trial
			}
			suspect = 0
		case !onTCP:
			suspect = 0
		}
	}
	return cost + float64(switches)*tl.Switch.Seconds()
}

// TodayChoice is the controller's fixed order for a class: a new source port only after loss, then the A/B; the
// verdict life doubles. Clean, lossy and held windows act as their rule verdicts do: lossy windows are suspect for
// loss, so they get today's loss order.
func TodayChoice(class Class) Choice {
	switch class {
	case Policed, Lossy:
		return Choice{Order: []string{RemedyPort, RemedyTCP}}
	case Queue:
		return Choice{Order: []string{RemedyTCP}}
	}
	return Choice{}
}

// candidates enumerates every order of a subset of the action set and every return delay.
func candidates(tl Timeline) []Choice {
	actions := []string{RemedyPort, RemedyHop, RemedyTCP}
	var orders [][]string
	var build func(prefix []string)
	build = func(prefix []string) {
		orders = append(orders, slices.Clone(prefix))
		for _, a := range actions {
			if !slices.Contains(prefix, a) {
				build(append(prefix, a))
			}
		}
	}
	build(nil)
	returns := []time.Duration{0}
	for r := tl.VerdictBase; r <= tl.VerdictMax; r *= 2 {
		returns = append(returns, r)
	}
	var out []Choice
	for _, o := range orders {
		for _, r := range returns {
			if r != 0 && !slices.Contains(o, RemedyTCP) {
				continue
			}
			out = append(out, Choice{Order: o, Return: r})
		}
	}
	return out
}

// Cell is one solved belief cell.
type Cell struct {
	Class  Class
	Gain   string
	Choice Choice
	// Cost and TodayCost are the expected costs, in seconds per hour, of the choice and of today's order in this
	// cell's mechanisms.
	Cost, TodayCost float64
}

// Solve returns the plan's cells: for every class and gain level with mechanisms in lib, the choice of least
// expected cost under the mechanisms' weights. A choice is kept only if it beats today's order by more than one
// second per hour; otherwise the cell keeps today's order. Clean cells always get no remedy.
func Solve(lib []Mechanism, tl Timeline) []Cell {
	type key struct {
		class Class
		gain  string
	}
	groups := map[key][]Mechanism{}
	for _, m := range lib {
		groups[key{m.Class, m.Gain}] = append(groups[key{m.Class, m.Gain}], m)
	}
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].class != keys[j].class {
			return keys[i].class < keys[j].class
		}
		return keys[i].gain < keys[j].gain
	})
	all := candidates(tl)
	var cells []Cell
	for _, k := range keys {
		ms := groups[k]
		expected := func(c Choice) float64 {
			var sum, w float64
			for _, m := range ms {
				sum += m.Weight * tl.Cost(m, c)
				w += m.Weight
			}
			return sum / w
		}
		today := TodayChoice(k.class)
		cell := Cell{Class: k.class, Gain: k.gain, Choice: today, Cost: expected(today), TodayCost: expected(today)}
		if k.class != Clean {
			for _, c := range all {
				if cost := expected(c); cost < cell.Cost-1 {
					cell.Choice, cell.Cost = c, cost
				}
			}
		}
		cells = append(cells, cell)
	}
	return cells
}

// Spread returns n held-out variants of lib: every mechanism's TCP gain and duration drawn around its own (×0.5–2,
// durations also sometimes persistent), cure flags kept, from seed. The solver never sees them.
func Spread(lib []Mechanism, n int, seed uint64) []Mechanism {
	rng := rand.New(rand.NewPCG(seed, seed+1))
	var out []Mechanism
	for range n {
		for _, m := range lib {
			v := m
			v.TCPGain = m.TCPGain * math.Exp2(rng.Float64()*2-1)
			if m.Lasts > 0 {
				v.Lasts = time.Duration(float64(m.Lasts) * math.Exp2(rng.Float64()*2-1))
			} else if rng.IntN(5) == 0 {
				v.Lasts = time.Duration(rng.Int64N(int64(time.Hour)))
			}
			out = append(out, v)
		}
	}
	return out
}

// Evaluate returns the weighted mean cost per hour of the plan and of today's order on mechanisms: each mechanism is
// handled by the cell of its class and gain (falling back to the class's any cell, then to today's order).
func EvaluatePlan(cells []Cell, ms []Mechanism, tl Timeline) (plan, today float64) {
	var w float64
	for _, m := range ms {
		choice := TodayChoice(m.Class)
		for _, c := range cells {
			if c.Class == m.Class && (c.Gain == m.Gain || c.Gain == GainAny) {
				choice = c.Choice
				if c.Gain == m.Gain {
					break
				}
			}
		}
		plan += m.Weight * tl.Cost(m, choice)
		today += m.Weight * tl.Cost(m, TodayChoice(m.Class))
		w += m.Weight
	}
	return plan / w, today / w
}
