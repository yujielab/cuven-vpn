package cover

import (
	"math"
	"math/bits"
	"math/rand/v2"
	"slices"
	"time"
)

// Inputs are the values an event hands the machines. The engine fills what the event defines; the validator lets
// a handler read only those.
type Inputs struct {
	// Room is how many more events the engine's schedule accepts.
	Room                int
	Silence             time.Duration
	SRTT, InnerRTT      time.Duration
	ReqCount            int
	ReqWindow, ReqDelay time.Duration
	ReqMix              Mix
}

// valueLimit bounds every value a program computes (2^61 ns, 73 years: InNow never reaches it), so sums and
// differences of two values never overflow int64 and every duration stays far
// inside time.Duration.
const valueLimit = 1 << 61

// MinWakeGap is the shortest time between two timer wakes of one runtime, whatever wakes it (machine timers, gap
// fillers, any number of machines): the machines wake the engine at most 1000 times a second. A timer event
// sooner after the last one runs nothing; Deadline never reports a time before lastWake + MinWakeGap.
const MinWakeGap = time.Millisecond

// MinTimer is the shortest machine timer: a machine cannot wake the engine more than 20 times a second by its timer.
const MinTimer = 50 * time.Millisecond

// MaxWork is the most random draws (offsets, classes, gap-filler draws) all machines together make for one event.
// A handler that would exceed it stops where it is, so the CPU an event costs is bounded whatever the set.
const MaxWork = 2 * MaxEmit

// Runtime runs one Set for one tunnel (client) or one carrier session (relay). It is not safe for concurrent use:
// the engine calls it under its own lock, with the engine's random source, so machines and the engine draw from one
// sequence.
type Runtime struct {
	_ [0]func()

	side    Side
	rng     *rand.Rand
	epoch   time.Time
	connect func(time.Time) bool
	inst    []instance

	// The buffer of the handler that runs: offsets and their classes, and a pending request.
	offsets  []time.Duration
	classes  []Class
	request  Request
	lastWake int64 // Tick of the last timer event that ran machines; 0 before the first.
	emitted  int   // Dummies scheduled for the event being dispatched, at most MaxEmit.
	work     int   // Draws made for the event being dispatched, at most MaxWork.
	// workTotal is every draw since the runtime started.
	workTotal int64
}

type rateSlot struct {
	second int64 // Tick the counting second started; 0 before the first event.
	count  int64
}

type instance struct {
	m       *Machine
	cum     [][]int // Cumulative weights of each table.
	regs    [NumRegisters]int64
	state   uint8
	rate    [MaxRateSlots]rateSlot
	timer   int64 // Tick; 0 when disarmed.
	fillers []gapState
}

// Gap filler states.
const (
	gapIdle  = 0
	gapBurst = 1
	gapGap   = 2
)

type gapState struct {
	g        *GapFiller
	state    uint8
	tokens   [2][MaxGapBins]int // Burst, gap.
	last     int64              // Tick of the previous packet, real or dummy; 0 before the first.
	deadline int64              // Tick a dummy is due; 0 while none is pending.
	drawn    int                // Bin of the pending timeout.
}

// NewRuntime returns a runtime for set, which must be valid, drawing from rng. now is the runtime's epoch and
// connect is the engine's connect episode allowance (client; nil denies it).
func NewRuntime(set *Set, rng *rand.Rand, now time.Time, connect func(time.Time) bool) *Runtime {
	rt := &Runtime{side: set.Side, rng: rng, epoch: now, connect: connect}
	rt.inst = make([]instance, len(set.Machines))
	for i := range set.Machines {
		m := &set.Machines[i]
		in := &rt.inst[i]
		in.m = m
		for _, tab := range m.Tables {
			cum := make([]int, len(tab.Weights))
			total := 0
			for j, w := range tab.Weights {
				total += int(w)
				cum[j] = total
			}
			in.cum = append(in.cum, cum)
		}
		in.fillers = make([]gapState, len(m.GapFillers))
		for j := range m.GapFillers {
			g := &m.GapFillers[j]
			f := &in.fillers[j]
			f.g = g
			f.drawn = -1
			copy(f.tokens[0][:], intsOf(g.Burst))
			copy(f.tokens[1][:], intsOf(g.Gap))
		}
	}
	return rt
}

func intsOf(b []uint8) []int {
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return out
}

// tick is now in nanoseconds since the epoch plus one, within [1, valueLimit]: a clock behind the epoch reads as
// the epoch, so 0 keeps meaning "none".
func (rt *Runtime) tick(now time.Time) int64 {
	return min(max(int64(now.Sub(rt.epoch)), 0), valueLimit-1) + 1
}

// spend takes n draws from the event's work budget and reports whether they fit.
func (rt *Runtime) spend(n int) bool {
	if rt.work+n > MaxWork {
		rt.work = MaxWork
		return false
	}
	rt.work += n
	return true
}

func (rt *Runtime) at(tick int64) time.Time { return rt.epoch.Add(time.Duration(tick - 1)) }

func (in *instance) enabled(p Profile) bool { return in.m.Profiles&(1<<p) != 0 }

// deadline returns the instance's earliest timer or gap filler deadline, 0 when none.
func (in *instance) deadline() int64 {
	next := in.timer
	for i := range in.fillers {
		if d := in.fillers[i].deadline; d != 0 && (next == 0 || d < next) {
			next = d
		}
	}
	return next
}

// Deadline returns when the next EvTimer is due for the machines that run in profile p.
func (rt *Runtime) Deadline(p Profile) (time.Time, bool) {
	var next int64
	for i := range rt.inst {
		in := &rt.inst[i]
		if !in.enabled(p) {
			continue
		}
		if d := in.deadline(); d != 0 && (next == 0 || d < next) {
			next = d
		}
	}
	if next == 0 {
		return time.Time{}, false
	}
	if rt.lastWake != 0 {
		next = max(next, rt.lastWake+int64(MinWakeGap))
	}
	return rt.at(next), true
}

// Dispatch runs ev through every machine that runs in profile p, in set order, and hands each scheduled dummy to
// push. For EvTimer only machines with a due deadline run. It reports whether anything was scheduled or a machine
// armed a deadline it did not have, so the engine knows to wake its loop.
func (rt *Runtime) Dispatch(ev EventKind, p Profile, now time.Time, inputs Inputs, push func(Event)) (woke bool) {
	t := rt.tick(now)
	rt.emitted, rt.work = 0, 0
	if ev == EvTimer && rt.lastWake != 0 && t < rt.lastWake+int64(MinWakeGap) {
		return false
	}
	for i := range rt.inst {
		in := &rt.inst[i]
		if !in.enabled(p) {
			continue
		}
		armed := in.deadline() != 0
		if ev == EvTimer {
			due := in.timer != 0 && in.timer <= t
			for j := range in.fillers {
				if d := in.fillers[j].deadline; d != 0 && d <= t {
					due = true
				}
			}
			if !due {
				continue
			}
			rt.lastWake = t
			if in.timer != 0 && in.timer <= t {
				in.timer = 0
			}
		}
		if h := in.handler(ev); h != nil && rt.run(in, h, p, t, &inputs, push) {
			woke = true
		}
		if ev == EvTimer {
			// A gap filler still due after the timer handler ran (no handler
			// in this state, or it stopped before firing) goes idle, so a
			// past deadline never makes the engine spin.
			for j := range in.fillers {
				if f := &in.fillers[j]; f.deadline != 0 && f.deadline <= t {
					f.state, f.deadline, f.drawn = gapIdle, 0, -1
				}
			}
		}
		if !armed && in.deadline() != 0 {
			woke = true
		}
	}
	rt.workTotal += int64(rt.work)
	return woke
}

// Work returns the budgeted draws (offsets, classes and gap-filler draws, as MaxWork counts them) the machines made
// since the runtime started.
func (rt *Runtime) Work() int64 { return rt.workTotal }

func (in *instance) handler(ev EventKind) *Handler {
	bit := uint32(1) << in.state
	for i := range in.m.Handlers {
		h := &in.m.Handlers[i]
		if h.Event == ev && h.States&bit != 0 {
			return h
		}
	}
	return nil
}

func clampValue(v int64) int64 { return min(max(v, -valueLimit), valueLimit) }

func clampDuration(v int64, hi time.Duration) time.Duration {
	return time.Duration(min(max(v, 0), int64(hi)))
}

func compare(kind uint8, a, b int64) bool {
	switch kind {
	case CmpGE:
		return a >= b
	case CmpGT:
		return a > b
	case CmpLE:
		return a <= b
	case CmpLT:
		return a < b
	case CmpEQ:
		return a == b
	case CmpNE:
		return a != b
	case CmpAlways:
		return true
	}
	return false
}

// run executes h and reports whether it scheduled anything.
func (rt *Runtime) run(in *instance, h *Handler, p Profile, now int64, inputs *Inputs, push func(Event)) bool {
	consts := in.m.Consts[p]
	get := func(r Ref) int64 {
		switch {
		case r.isReg():
			return in.regs[r]
		case r.isConst():
			return consts[r-refConst]
		case r.isImm():
			return int64(r - refImm)
		}
		switch Input(r - refInput) {
		case InNow:
			return now
		case InRoom:
			return int64(inputs.Room)
		case InSilence:
			return int64(inputs.Silence)
		case InSRTT:
			return int64(inputs.SRTT)
		case InInnerRTT:
			return int64(inputs.InnerRTT)
		case InReqCount:
			return int64(inputs.ReqCount)
		case InReqWindow:
			return int64(inputs.ReqWindow)
		case InReqDelay:
			return int64(inputs.ReqDelay)
		case InReqMix:
			return int64(inputs.ReqMix)
		}
		return 0
	}
	set := func(r Ref, v int64) { in.regs[r] = clampValue(v) }
	rt.offsets, rt.classes, rt.request = rt.offsets[:0], rt.classes[:0], Request{}
	scheduled := false
	ops := h.Ops
	for pc := 0; pc < len(ops); pc++ {
		op := &ops[pc]
		switch op.Code {
		case OpEnd:
			return scheduled
		case OpMov:
			set(op.A, get(op.B))
		case OpAdd:
			set(op.A, clampValue(get(op.B))+clampValue(get(op.C)))
		case OpSub:
			set(op.A, clampValue(get(op.B))-clampValue(get(op.C)))
		case OpMul:
			set(op.A, mulSaturating(clampValue(get(op.B)), clampValue(get(op.C))))
		case OpMin:
			set(op.A, min(get(op.B), get(op.C)))
		case OpMax:
			set(op.A, max(get(op.B), get(op.C)))
		case OpDefault:
			if v := get(op.B); v > 0 {
				set(op.A, v)
			} else {
				set(op.A, get(op.C))
			}
		case OpUniform:
			set(op.A, uniform(rt.rng, clampValue(get(op.B)), clampValue(get(op.C))))
		case OpScale:
			lo, hi := float64(get(op.C))/1000, float64(get(op.D))/1000
			set(op.A, scaleExact(rt.rng, clampValue(get(op.B)), lo, hi))
		case OpGuard:
			if !compare(op.Kind, get(op.A), get(op.B)) {
				return scheduled
			}
		case OpSkipIf:
			if compare(op.Kind, get(op.A), get(op.B)) {
				pc += int(op.C - refImm)
			}
		case OpChance:
			if ppm := get(op.A); ppm < 1_000_000 && rt.rng.Float64() >= float64(ppm)/1e6 {
				return scheduled
			}
		case OpRate:
			s := &in.rate[op.Kind]
			if s.second == 0 || now-s.second >= int64(time.Second) {
				s.second, s.count = now, 0
			}
			if s.count >= get(op.A) {
				return scheduled
			}
			s.count++
		case OpEngine:
			if op.Kind != HookConnectEpisode || rt.connect == nil || !rt.connect(rt.at(now)) {
				return scheduled
			}
		case OpOffsets:
			rt.offsets, rt.classes = rt.offsets[:0], rt.classes[:0]
			n := int(min(max(get(op.A), 0), MaxEmit))
			p1, p2 := get(op.B), get(op.C)
			for range n {
				if !rt.spend(1) {
					return scheduled
				}
				if d, ok := rt.drawOffset(in, op.Kind, p1, p2); ok {
					rt.offsets = append(rt.offsets, d)
				}
			}
			slices.Sort(rt.offsets)
		case OpClasses:
			d, ok := rt.dist(in.m, get(op.A))
			if !ok {
				return scheduled
			}
			rt.classes = rt.classes[:0]
			if !rt.spend(len(rt.offsets)) {
				return scheduled
			}
			for range rt.offsets {
				rt.classes = append(rt.classes, d.draw(rt.rng))
			}
		case OpOffClass:
			rt.offsets, rt.classes = rt.offsets[:0], rt.classes[:0]
			d, ok := rt.dist(in.m, get(op.D))
			if !ok {
				return scheduled
			}
			n := int(min(max(get(op.A), 0), MaxEmit))
			p1, p2 := get(op.B), get(op.C)
			for range n {
				if !rt.spend(2) {
					return scheduled
				}
				if o, ok := rt.drawOffset(in, op.Kind, p1, p2); ok {
					rt.offsets = append(rt.offsets, o)
					rt.classes = append(rt.classes, d.draw(rt.rng))
				}
			}
			// The offsets are sorted, the classes stay in draw order: the pairing of FRONT-era blunting.
			slices.Sort(rt.offsets)
		case OpRequest:
			rt.request = Request{
				Count:  int(min(max(get(op.A), 0), MaxRequestCount)),
				Window: clampDuration(get(op.B), MaxRequestWindow),
				Delay:  clampDuration(get(op.C), MaxRequestDelay),
				Mix:    Mix(op.Kind),
			}
		case OpEmit:
			if rt.emit(rt.at(now), clampDuration(get(op.A), MaxOffset), push) {
				scheduled = true
			}
		case OpGapReal:
			if !rt.spend(1) {
				return scheduled
			}
			in.fillers[op.Kind].real(rt.rng, now)
		case OpGapFire:
			if !rt.spend(1) {
				return scheduled
			}
			if in.fillers[op.Kind].fire(rt.rng, now) && rt.emitted < MaxEmit {
				rt.emitted++
				push(Event{At: rt.at(now), Class: Class(get(op.A))})
				scheduled = true
			}
		case OpTimer:
			if d := clampDuration(get(op.A), MaxOffset); d > 0 {
				in.timer = now + int64(max(d, MinTimer))
			} else {
				in.timer = 0
			}
		case OpGoto:
			in.state = uint8(op.A - refImm)
		}
	}
	return scheduled
}

// emit schedules the buffer from t0 with the pending request, the way the FRONT-era engine did: the request rides
// on the first dummy when it is due within RequestLead, else on an extra small dummy at t0 + U[0, RequestLead].
//
// start delays the buffer; a dummy whose start plus offset passes MaxOffset is dropped.
func (rt *Runtime) emit(now time.Time, start time.Duration, push func(Event)) bool {
	scheduled := false
	req := rt.request
	t0 := now.Add(start)
	for i, offset := range rt.offsets {
		if rt.emitted >= MaxEmit || offset > MaxOffset-start {
			break // Offsets are sorted: every later one is beyond too.
		}
		class := ClassSmall
		if i < len(rt.classes) {
			class = rt.classes[i]
		}
		e := Event{At: t0.Add(offset), Class: class}
		if i == 0 && req.Count > 0 && offset <= RequestLead {
			e.Request, req.Count = req, 0
		}
		rt.emitted++
		push(e)
		scheduled = true
	}
	if req.Count > 0 && rt.emitted < MaxEmit {
		rt.emitted++
		push(Event{At: t0.Add(Uniform(rt.rng, 0, RequestLead)), Class: ClassSmall, Request: req})
		scheduled = true
	}
	rt.offsets, rt.classes, rt.request = rt.offsets[:0], rt.classes[:0], Request{}
	return scheduled
}

func (rt *Runtime) dist(m *Machine, v int64) (*ClassDist, bool) {
	if v < 0 || v >= int64(len(m.Dists)) {
		return nil, false
	}
	return &m.Dists[v], true
}

func (d *ClassDist) draw(r *rand.Rand) Class {
	p := uint16(r.IntN(int(d.N)))
	for _, bin := range d.Bins {
		if p < bin.Cum {
			return bin.Class
		}
	}
	return d.Bins[len(d.Bins)-1].Class
}

// drawOffset draws one offset of distribution kind; it reports false for a draw that is dropped.
func (rt *Runtime) drawOffset(in *instance, kind uint8, p1, p2 int64) (time.Duration, bool) {
	r, m := rt.rng, in.m
	switch kind {
	case DistRayleigh:
		w := clampDuration(p1, MaxOffset/4)
		if w <= 0 {
			return 0, false
		}
		t := time.Duration(float64(w) * math.Sqrt(-2*math.Log1p(-r.Float64())))
		return t, t <= 4*w
	case DistUniform:
		return Uniform(r, clampDuration(p1, MaxOffset), clampDuration(p2, MaxOffset)), true
	case DistLogNormal:
		median := clampDuration(p1, MaxOffset)
		sigma := float64(p2) / 1000
		f := float64(float64(median) * math.Exp(float64(sigma*r.NormFloat64())))
		if !(f >= 0 && f <= float64(MaxOffset)) {
			return 0, false
		}
		return time.Duration(f), true
	case DistExponential:
		mean := clampDuration(p1, MaxOffset)
		t := time.Duration(float64(mean) * r.ExpFloat64())
		return t, t >= 0 && t <= MaxOffset
	case DistEmpirical:
		if p1 < 0 || p1 >= int64(len(m.Tables)) {
			return 0, false
		}
		tab, cum := &m.Tables[p1], in.cum[p1]
		pick := r.IntN(cum[len(cum)-1])
		// The first bin whose cumulative weight passes pick (zero-weight bins never match).
		bin, _ := slices.BinarySearch(cum, pick+1)
		lo := time.Duration(0)
		if bin > 0 {
			lo = tab.Edges[bin-1] + 1
		}
		t := Uniform(r, lo, tab.Edges[bin]) * time.Duration(p2) / 1000
		return t, t >= 0 && t <= MaxOffset
	}
	return 0, false
}

// uniform is Uniform on integers: lo when hi ≤ lo.
func uniform(r *rand.Rand, lo, hi int64) int64 {
	if hi <= lo {
		return lo
	}
	return lo + r.Int64N(hi-lo+1)
}

// scaleExact multiplies d by a factor uniform in [lo, hi), rounding every step explicitly so no platform fuses
// the multiply-adds: the schedule is the same on every architecture.
func scaleExact(r *rand.Rand, d int64, lo, hi float64) int64 {
	u := float64((hi - lo) * r.Float64())
	f := float64(lo + u)
	v := float64(float64(d) * f)
	if !(v > -valueLimit && v < valueLimit) {
		if v > 0 {
			return valueLimit
		}
		return -valueLimit
	}
	return int64(v)
}

func mulSaturating(a, b int64) int64 {
	neg := (a < 0) != (b < 0)
	hi, lo := bits.Mul64(uint64(abs64(a)), uint64(abs64(b)))
	v := int64(valueLimit)
	if hi == 0 && lo <= valueLimit {
		v = int64(lo)
	}
	if neg {
		return -v
	}
	return v
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// real records a real packet at now.
func (f *gapState) real(r *rand.Rand, now int64) {
	if f.state != gapIdle && f.last != 0 {
		f.remove(f.state, f.bin(now-f.last))
	}
	f.last = now
	f.state = gapBurst
	f.draw(r, now)
}

// fire reports whether a dummy is due at now; when it is, the filler moves to its gap histogram.
func (f *gapState) fire(r *rand.Rand, now int64) bool {
	if f.deadline == 0 || now < f.deadline {
		return false
	}
	f.remove(f.state, f.drawn)
	f.last = now
	f.state = gapGap
	f.draw(r, now)
	return true
}

func (f *gapState) bins() int { return len(f.g.Burst) }

// bin returns the bin of a gap; gaps below 2·Base count as the first bin.
func (f *gapState) bin(gap int64) int {
	n := gap / int64(f.g.Base)
	inf := f.bins() - 1
	bin := 0
	for n >= 2 && bin < inf {
		n >>= 1
		bin++
	}
	return bin
}

func (f *gapState) remove(s uint8, bin int) {
	inf := f.bins() - 1
	if s == gapIdle || bin < 0 || bin >= inf {
		return
	}
	h := &f.tokens[s-1]
	if h[bin] > 0 {
		h[bin]--
	}
	for _, n := range h[:inf] {
		if n > 0 {
			return
		}
	}
	initial := f.g.Burst
	if s == gapGap {
		initial = f.g.Gap
	}
	for i, n := range initial {
		h[i] = int(n)
	}
}

func (f *gapState) draw(r *rand.Rand, now int64) {
	h := &f.tokens[f.state-1]
	nbins := f.bins()
	total := 0
	for _, n := range h[:nbins] {
		total += n
	}
	pick := r.IntN(total)
	bin := 0
	for ; bin < nbins; bin++ {
		if pick < h[bin] {
			break
		}
		pick -= h[bin]
	}
	if bin >= nbins-1 {
		f.state, f.deadline, f.drawn = gapIdle, 0, -1
		return
	}
	lo := f.g.Base << bin
	f.drawn = bin
	f.deadline = now + int64(Uniform(r, lo, 2*lo-1))
}
