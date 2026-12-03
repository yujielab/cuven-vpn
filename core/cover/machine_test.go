package cover

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

var machineEpoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestBuiltinsValidAndRoundTrip(t *testing.T) {
	for _, set := range []*Set{BuiltinClient(), BuiltinRelay()} {
		enc, err := set.Encode()
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseSet(enc)
		if err != nil {
			t.Fatal(err)
		}
		again, err := back.Encode()
		if err != nil || !bytes.Equal(enc, again) {
			t.Fatalf("set does not round-trip: %v", err)
		}
		for i := range set.Machines {
			m := &set.Machines[i]
			b, err := m.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if len(b) > MaxMachineBytes {
				t.Fatalf("%s: %d bytes", m.Name, len(b))
			}
			pm, err := ParseMachine(b)
			if err != nil {
				t.Fatalf("%s: %v", m.Name, err)
			}
			if b2, _ := pm.Encode(); !bytes.Equal(b, b2) {
				t.Fatalf("%s does not round-trip", m.Name)
			}
		}
		d1, err := set.Digest()
		if err != nil || d1 == [8]byte{} {
			t.Fatalf("digest %x %v", d1, err)
		}
	}
	c, _ := BuiltinClient().Digest()
	r, _ := BuiltinRelay().Digest()
	if c == r {
		t.Fatal("client and relay sets share a digest")
	}
}

// refClient is the client engine v0's machine part, written with the reference functions.
type refClient struct {
	r           *rand.Rand
	state       *State
	flows       FlowLimiter
	agf         *AGF
	lastEpisode time.Time
}

func (c *refClient) episode(now time.Time, p ClientParams) []Event {
	e := PlanEpisode(c.r, p)
	return Events(c.r, now, e.Offsets, e.Classes, e.Request)
}

func (c *refClient) dispatch(ev EventKind, p ClientParams, now time.Time, in Inputs) []Event {
	switch ev {
	case EvIdleEnd:
		if in.Silence < p.IdleGap {
			return nil
		}
		if (!c.lastEpisode.IsZero() && now.Sub(c.lastEpisode) < p.EpisodeSpacing) || in.Room <= 0 {
			return nil
		}
		c.lastEpisode = now
		return c.episode(now, p)
	case EvCarrierUp:
		if in.Room > 0 && c.state.ConnectEpisode(now) {
			return c.episode(now, p)
		}
	case EvFlowStart:
		if in.Room > 0 && c.flows.Admit(c.r, now, p) {
			b := PlanBlunt(c.r, p, in.SRTT, in.InnerRTT)
			offsets := make([]time.Duration, b.Up)
			classes := make([]Class, b.Up)
			for i := range offsets {
				offsets[i] = Uniform(c.r, 0, b.UpWindow)
				classes[i] = BluntClass(c.r)
			}
			slices.Sort(offsets)
			return Events(c.r, now, offsets, classes, b.Request)
		}
	case EvRealSent:
		if p.AGF {
			c.agf.Real(c.r, now)
		}
	case EvTimer:
		if p.AGF && c.agf.Fire(c.r, now) {
			return []Event{{At: now, Class: ClassReal}}
		}
	}
	return nil
}

func eventsString(events []Event) string {
	var b bytes.Buffer
	for _, e := range events {
		fmt.Fprintf(&b, "%d/%d/%v;", e.At.UnixNano(), e.Class, e.Request)
	}
	return b.String()
}

// TestBuiltinMatchesReference drives the built-in client machines and the engine v0 functions with the same
// random event streams and seeds, and requires the same events, deadlines and random sequence.
func TestBuiltinMatchesReference(t *testing.T) {
	for seed := uint64(1); seed <= 200; seed++ {
		script := rand.New(rand.NewPCG(seed, 7))
		r1, r2 := SeededRand(seed), SeededRand(seed)
		ref := &refClient{r: r2, state: NewState(), agf: NewAGF()}
		rt := NewRuntime(BuiltinClient(), r1, machineEpoch, NewState().ConnectEpisode)
		now := machineEpoch
		for step := range 400 {
			now = now.Add(time.Duration(script.Int64N(int64(4 * time.Second))))
			expensive, constrained := script.IntN(4) == 0, script.IntN(5) == 0
			level := Level(1 + script.IntN(2))
			p := Client(level, expensive, constrained)
			profile, _ := ClientProfile(level, expensive, constrained)
			ev := []EventKind{EvIdleEnd, EvCarrierUp, EvFlowStart, EvRealSent, EvTimer, EvRealSent, EvTimer}[script.IntN(7)]
			in := Inputs{
				Room:     script.IntN(3) * 1000,
				Silence:  time.Duration(script.Int64N(int64(20 * time.Second))),
				SRTT:     time.Duration(script.Int64N(int64(400 * time.Millisecond))),
				InnerRTT: time.Duration(script.Int64N(int64(600 * time.Millisecond))),
			}
			if script.IntN(3) == 0 {
				in.InnerRTT = 0
			}
			if script.IntN(4) == 0 {
				in.SRTT = 0
			}
			// The reference reads the timer only when the gap filler is due, like the engine v0's Fire.
			var got []Event
			rt.Dispatch(ev, profile, now, in, func(e Event) { got = append(got, e) })
			want := ref.dispatch(ev, p, now, in)
			if g, w := eventsString(got), eventsString(want); g != w {
				t.Fatalf("seed %d step %d event %d: got %s want %s", seed, step, ev, g, w)
			}
			gd, gok := rt.Deadline(profile)
			wd, wok := ref.agf.Deadline()
			if !p.AGF {
				wd, wok = time.Time{}, false
			}
			if gok != wok || !gd.Equal(wd) {
				t.Fatalf("seed %d step %d: deadline %v %v, want %v %v", seed, step, gd, gok, wd, wok)
			}
			if r1.Uint64() != r2.Uint64() {
				t.Fatalf("seed %d step %d: random sequences diverged", seed, step)
			}
		}
	}
}

func TestBuiltinRelayMatchesReference(t *testing.T) {
	for seed := uint64(1); seed <= 100; seed++ {
		script := rand.New(rand.NewPCG(seed, 9))
		level := Level(1 + seed%2)
		params := Relay(level)
		profile, _ := RelayProfile(level)
		r1, r2 := SeededRand(seed), SeededRand(seed)
		rt := NewRuntime(BuiltinRelay(), r1, machineEpoch, nil)
		agf := NewAGF()
		now := machineEpoch
		for step := range 300 {
			now = now.Add(time.Duration(script.Int64N(int64(time.Second))))
			var got, want []Event
			push := func(e Event) { got = append(got, e) }
			switch script.IntN(3) {
			case 0:
				req := Request{Count: 1 + script.IntN(2000), Window: time.Duration(script.Int64N(int64(20 * time.Second))),
					Delay: time.Duration(script.Int64N(int64(10 * time.Second))), Mix: Mix(script.IntN(3))}
				room := script.IntN(2500)
				rt.Dispatch(EvRequest, profile, now, Inputs{Room: room, ReqCount: req.Count, ReqWindow: req.Window,
					ReqDelay: req.Delay, ReqMix: req.Mix}, push)
				if count := min(req.Count, params.MaxCount, room); count > 0 {
					start := now.Add(min(req.Delay, params.MaxDelay))
					for _, offset := range Offsets(r2, count, min(req.Window, params.MaxWindow)) {
						want = append(want, Event{At: start.Add(offset), Class: req.Mix.Class(r2)})
					}
				}
			case 1:
				rt.Dispatch(EvRealSent, profile, now, Inputs{}, push)
				if params.AGF {
					agf.Real(r2, now)
				}
			default:
				rt.Dispatch(EvTimer, profile, now, Inputs{}, push)
				if params.AGF && agf.Fire(r2, now) {
					want = append(want, Event{At: now, Class: ClassReal})
				}
			}
			if g, w := eventsString(got), eventsString(want); g != w {
				t.Fatalf("seed %d step %d: got %s want %s", seed, step, g, w)
			}
			if r1.Uint64() != r2.Uint64() {
				t.Fatalf("seed %d step %d: random sequences diverged", seed, step)
			}
		}
	}
}

// testMachine is a small valid client machine that exercises the parts the built-ins do not use.
func testMachine() Machine {
	return Machine{
		Name: "test-machine", Side: SideClient, Profiles: 0b111, States: 3,
		Consts: [][]int64{{int64(time.Second), 3, 500}, {int64(time.Second), 3, 500}, {int64(time.Second), 3, 500}},
		Dists:  []ClassDist{{N: 10, Bins: []ClassBin{{5, ClassSmall}, {10, ClassLarge}}}},
		Tables: []Table{{Edges: []time.Duration{10 * time.Millisecond, 50 * time.Millisecond}, Weights: []uint16{1, 3}}},
		Handlers: []Handler{
			{Event: EvCarrierUp, States: 0b001, Ops: []Op{
				{Code: OpOffsets, Kind: DistLogNormal, A: Const(1), B: Const(0), C: Const(2)},
				{Code: OpClasses, A: Imm(0)},
				{Code: OpEmit, A: Imm(0)},
				{Code: OpTimer, A: Const(0)},
				{Code: OpGoto, A: Imm(1)},
			}},
			{Event: EvTimer, States: 0b010, Ops: []Op{
				{Code: OpOffClass, Kind: DistEmpirical, A: Imm(4), B: Imm(0), C: Const(2), D: Imm(0)},
				{Code: OpEmit, A: Imm(0)},
				{Code: OpGoto, A: Imm(2)},
			}},
			{Event: EvFlowStart, States: 0b111, Ops: []Op{
				{Code: OpRate, Kind: 1, A: Imm(2)},
				{Code: OpOffsets, Kind: DistExponential, A: Imm(2), B: In(InSRTT)},
				{Code: OpEmit, A: Imm(0)},
			}},
		},
	}
}

func TestInterpreterFeatures(t *testing.T) {
	m := testMachine()
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	set := &Set{Side: SideClient, Machines: []Machine{m}}
	rt := NewRuntime(set, SeededRand(3), machineEpoch, nil)
	var got []Event
	push := func(e Event) { got = append(got, e) }
	now := machineEpoch.Add(time.Second)
	if !rt.Dispatch(EvCarrierUp, ProfileBalanced, now, Inputs{}, push) {
		t.Fatal("carrier up scheduled nothing")
	}
	for _, e := range got {
		if e.At.Before(now) || e.At.After(now.Add(MaxOffset)) || (e.Class != ClassSmall && e.Class != ClassLarge) {
			t.Fatalf("event %+v", e)
		}
	}
	if d, ok := rt.Deadline(ProfileBalanced); !ok || !d.Equal(now.Add(time.Second)) {
		t.Fatalf("timer %v %v", d, ok)
	}
	// Not due yet: nothing runs.
	got = nil
	rt.Dispatch(EvTimer, ProfileBalanced, now.Add(time.Second-1), Inputs{}, push)
	if len(got) != 0 {
		t.Fatal("timer fired early")
	}
	rt.Dispatch(EvTimer, ProfileBalanced, now.Add(time.Second), Inputs{}, push)
	if len(got) != 4 {
		t.Fatalf("empirical burst: %d events", len(got))
	}
	for _, e := range got {
		off := e.At.Sub(now.Add(time.Second))
		if off < 0 || off > 25*time.Millisecond { // Edges ≤ 50 ms scaled by 500 ‰.
			t.Fatalf("empirical offset %v", off)
		}
	}
	if _, ok := rt.Deadline(ProfileBalanced); ok {
		t.Fatal("timer still armed")
	}
	// State 2 has no timer handler and no carrier-up handler.
	got = nil
	rt.Dispatch(EvCarrierUp, ProfileBalanced, now, Inputs{}, push)
	if len(got) != 0 {
		t.Fatal("state 2 ran the state 0 handler")
	}
	// Rate slot 1 allows two flows per second.
	n := 0
	for i := range 5 {
		got = nil
		rt.Dispatch(EvFlowStart, ProfileBalanced, now.Add(time.Duration(i)*time.Millisecond), Inputs{SRTT: 100 * time.Millisecond}, push)
		if len(got) > 0 {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("rate let %d flows through", n)
	}
}

func TestInterpreterBoundsAndArithmetic(t *testing.T) {
	m := Machine{
		Name: "bounds", Side: SideClient, Profiles: 1, States: 1,
		Consts: [][]int64{{MaxConstValue}, {0}, {0}},
		Handlers: []Handler{{Event: EvCarrierUp, States: 1, Ops: []Op{
			{Code: OpMul, A: Reg(0), B: Const(0), C: Const(0)},                    // Saturates.
			{Code: OpMul, A: Reg(1), B: Reg(0), C: Reg(0)},                        // Still saturated.
			{Code: OpSub, A: Reg(2), B: Imm(0), C: Reg(1)},                        // Negative saturation.
			{Code: OpOffsets, Kind: DistUniform, A: Reg(0), B: Reg(2), C: Reg(0)}, // Clamped to [0, MaxOffset], MaxEmit draws.
			{Code: OpRequest, A: Reg(0), B: Reg(0), C: Reg(0)},
			{Code: OpEmit, A: Reg(0)},
			{Code: OpTimer, A: Reg(2)}, // Negative: disarmed.
		}}},
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	rt := NewRuntime(&Set{Side: SideClient, Machines: []Machine{m}}, SeededRand(1), machineEpoch, nil)
	var got []Event
	rt.Dispatch(EvCarrierUp, ProfileBalanced, machineEpoch, Inputs{}, func(e Event) { got = append(got, e) })
	if rt.inst[0].regs[0] != valueLimit || rt.inst[0].regs[1] != valueLimit || rt.inst[0].regs[2] != -valueLimit {
		t.Fatalf("registers %v", rt.inst[0].regs[:3])
	}
	requests := 0
	for _, e := range got {
		if e.Request.Count > 0 {
			requests++
		}
	}
	// Started at MaxOffset, every dummy is beyond it and dropped; only the request-only dummy remains.
	if len(got) != 1 || requests != 1 {
		t.Fatalf("%d events with %d requests, want only the request", len(got), requests)
	}
	for _, e := range got {
		if e.At.Before(machineEpoch.Add(MaxOffset)) || e.At.After(machineEpoch.Add(MaxOffset+RequestLead)) {
			t.Fatalf("event at %v", e.At.Sub(machineEpoch))
		}
		if e.Request.Count > MaxRequestCount || e.Request.Window > MaxRequestWindow || e.Request.Delay > MaxRequestDelay {
			t.Fatalf("request %+v", e.Request)
		}
	}
	if _, ok := rt.Deadline(ProfileBalanced); ok {
		t.Fatal("negative timer armed")
	}
	// Profiles: the machine sleeps outside its profile.
	got = nil
	rt.Dispatch(EvCarrierUp, ProfileStrong, machineEpoch, Inputs{}, func(e Event) { got = append(got, e) })
	if len(got) != 0 {
		t.Fatal("machine ran outside its profiles")
	}
}

func TestValidatorRejects(t *testing.T) {
	cases := map[string]func(m *Machine){
		"side":            func(m *Machine) { m.Side = 3 },
		"profiles":        func(m *Machine) { m.Profiles = 0 },
		"profile beyond":  func(m *Machine) { m.Profiles = 0b1000 },
		"name":            func(m *Machine) { m.Name = "" },
		"name byte":       func(m *Machine) { m.Name = "a b" },
		"states":          func(m *Machine) { m.States = 33 },
		"const tables":    func(m *Machine) { m.Consts = m.Consts[:2] },
		"const ragged":    func(m *Machine) { m.Consts[1] = m.Consts[1][:1] },
		"const negative":  func(m *Machine) { m.Consts[0][0] = -1 },
		"const large":     func(m *Machine) { m.Consts[0][0] = MaxConstValue + 1 },
		"dist end":        func(m *Machine) { m.Dists[0].N = 11 },
		"dist order":      func(m *Machine) { m.Dists[0].Bins[1].Cum = 5 },
		"dist class":      func(m *Machine) { m.Dists[0].Bins[0].Class = NumClasses },
		"table edges":     func(m *Machine) { m.Tables[0].Edges[1] = m.Tables[0].Edges[0] },
		"table offset":    func(m *Machine) { m.Tables[0].Edges[1] = MaxOffset + 1 },
		"table weight":    func(m *Machine) { m.Tables[0].Weights = []uint16{0, 0} },
		"handler event":   func(m *Machine) { m.Handlers[0].Event = EvRequest },
		"handler states":  func(m *Machine) { m.Handlers[0].States = 0b1000 },
		"handler overlap": func(m *Machine) { m.Handlers[1].Event = EvCarrierUp; m.Handlers[1].States = 1 },
		"no ops":          func(m *Machine) { m.Handlers[0].Ops = nil },
		"too many ops":    func(m *Machine) { m.Handlers[0].Ops = make([]Op, MaxOps+1) },
		"opcode":          func(m *Machine) { m.Handlers[0].Ops[0].Code = opLimit },
		"kind on mov":     func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpMov, Kind: 1, A: Reg(0), B: Imm(1)} },
		"dst not reg":     func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpMov, A: Const(0), B: Imm(1)} },
		"const undefined": func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpMov, A: Reg(0), B: Const(7)} },
		"input undefined": func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpMov, A: Reg(0), B: In(InSilence)} },
		"input beyond":    func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpMov, A: Reg(0), B: Ref(refInput + 15)} },
		"skip past end":   func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpSkipIf, Kind: CmpAlways, C: Imm(5)} },
		"skip zero":       func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpSkipIf, Kind: CmpAlways, C: Imm(0)} },
		"skip register":   func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpSkipIf, Kind: CmpAlways, C: Reg(1)} },
		"comparison":      func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpGuard, Kind: CmpAlways} },
		"distribution":    func(m *Machine) { m.Handlers[0].Ops[0].Kind = distLimit },
		"lognormal shape": func(m *Machine) { m.Handlers[0].Ops[0].C = Imm(0) },
		"class dist":      func(m *Machine) { m.Handlers[0].Ops[1].A = Imm(1) },
		"class input":     func(m *Machine) { m.Handlers[0].Ops[1].A = In(InNow) },
		"table index":     func(m *Machine) { m.Handlers[1].Ops[0].B = Imm(1) },
		"goto":            func(m *Machine) { m.Handlers[0].Ops[4].A = Imm(3) },
		"rate slot":       func(m *Machine) { m.Handlers[2].Ops[0].Kind = MaxRateSlots },
		"hook":            func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpEngine, Kind: hookLimit} },
		"mix":             func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpRequest, Kind: 3, A: Imm(1), B: Imm(1), C: Imm(1)} },
		"unused operand":  func(m *Machine) { m.Handlers[0].Ops[2].B = Imm(1) },
		"gap filler":      func(m *Machine) { m.Handlers[0].Ops[0] = Op{Code: OpGapReal} },
		"empty gap": func(m *Machine) {
			m.GapFillers = []GapFiller{{Base: time.Millisecond, Burst: []uint8{0, 1}, Gap: []uint8{1, 1}}}
		},
		"gap base": func(m *Machine) {
			m.GapFillers = []GapFiller{{Base: time.Second, Burst: []uint8{1, 1}, Gap: []uint8{1, 1}}}
		},
		"gap span": func(m *Machine) {
			m.GapFillers = []GapFiller{{Base: 100 * time.Millisecond, Burst: make([]uint8, 16), Gap: make([]uint8, 16)}}
			m.GapFillers[0].Burst[0], m.GapFillers[0].Gap[0] = 1, 1
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m := testMachine()
			mutate(&m)
			if err := m.Validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	relay := BuiltinRelay().Machines[0]
	relay.Handlers = append([]Handler(nil), relay.Handlers...)
	relay.Handlers[0].Ops = append([]Op{{Code: OpRequest, A: Imm(1), B: Imm(1), C: Imm(1)}}, relay.Handlers[0].Ops...)
	if relay.Validate() == nil {
		t.Fatal("relay machine may attach a request")
	}
	if (&Set{Side: SideClient, Machines: []Machine{testMachine(), testMachine()}}).Validate() == nil {
		t.Fatal("duplicate names accepted")
	}
	if (&Set{Side: SideRelay, Machines: []Machine{testMachine()}}).Validate() == nil {
		t.Fatal("client machine in a relay set accepted")
	}
}

func TestParseRejectsTruncationAndTrailing(t *testing.T) {
	m := testMachine()
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for n := range len(b) {
		if _, err := ParseMachine(b[:n]); err == nil {
			t.Fatalf("truncated at %d accepted", n)
		}
	}
	if _, err := ParseMachine(append(bytes.Clone(b), 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
	big := make([]byte, MaxMachineBytes+1)
	copy(big, b)
	if _, err := ParseMachine(big); err == nil {
		t.Fatal("oversized encoding accepted")
	}
}

// FuzzParseMachine: any input either fails or is a valid machine that round-trips and runs within its bounds.
func FuzzParseMachine(f *testing.F) {
	for _, s := range []*Set{BuiltinClient(), BuiltinRelay()} {
		for i := range s.Machines {
			b, _ := s.Machines[i].Encode()
			f.Add(b)
		}
	}
	tm := testMachine()
	b, _ := tm.Encode()
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseMachine(data)
		if err != nil {
			return
		}
		enc, err := m.Encode()
		if err != nil || !bytes.Equal(enc, data) {
			t.Fatalf("accepted input does not round-trip: %v", err)
		}
		rt := NewRuntime(&Set{Side: m.Side, Machines: []Machine{m}}, SeededRand(1), machineEpoch, func(time.Time) bool { return true })
		now := machineEpoch
		for i := range 40 {
			now = now.Add(time.Duration(i) * 37 * time.Millisecond)
			n := 0
			for p := range Profile(m.Side.profiles()) {
				for ev := EvCarrierUp; ev < evLimit; ev++ {
					if !m.Side.validEvent(ev) {
						continue
					}
					rt.Dispatch(ev, p, now, Inputs{Room: 100, Silence: 3 * time.Second, SRTT: 50 * time.Millisecond,
						ReqCount: 10, ReqWindow: time.Second, ReqMix: Mix(i % 4)}, func(e Event) {
						n++
						if e.At.Before(now) || e.At.After(now.Add(MaxOffset+RequestLead)) || e.Class >= NumClasses {
							t.Fatalf("event %+v at %v", e, now)
						}
					})
					if n > MaxEmit*int(m.Side.profiles())*int(evLimit) {
						t.Fatalf("%d events", n)
					}
				}
				if d, ok := rt.Deadline(p); ok && (!d.After(now) || d.After(now.Add(MaxOffset))) {
					t.Fatalf("deadline %v after the timer ran at %v", d, now)
				}
			}
		}
	})
}

// BenchmarkDispatchRealSent is the per-packet cost of the machines at 强 (ROADMAP16 §1.7: D15 ≤ 0.4 µs per packet).
func BenchmarkDispatchRealSent(b *testing.B) {
	rt := NewRuntime(BuiltinClient(), SeededRand(1), machineEpoch, nil)
	push := func(Event) {}
	now := machineEpoch
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		now = now.Add(300 * time.Microsecond)
		rt.Dispatch(EvRealSent, ProfileStrong, now, Inputs{Room: 100}, push)
		if i%8 == 0 {
			rt.Dispatch(EvTimer, ProfileStrong, now, Inputs{Room: 100}, push)
		}
	}
}

// BenchmarkDispatchEpisode is one FRONT episode at 强.
func BenchmarkDispatchEpisode(b *testing.B) {
	rt := NewRuntime(BuiltinClient(), SeededRand(1), machineEpoch, nil)
	push := func(Event) {}
	now := machineEpoch
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(10 * time.Second)
		rt.Dispatch(EvIdleEnd, ProfileStrong, now, Inputs{Room: 100, Silence: 10 * time.Second}, push)
	}
}

func TestLedger(t *testing.T) {
	var l Ledger
	l.AddPayload(Upstream, 1000)
	l.Add(Upstream, SourceCMR, 500)
	l.Add(Upstream, SourceMorph, 30)
	l.Add(Upstream, SourceU5, 10)
	l.Add(Downstream, SourceP8, 7)
	l.Add(Upstream, NumSources, 99)
	l.Add(Direction(2), SourceCMR, 99)
	l.Add(Upstream, SourceCMR, -5)
	if l.Total(Upstream) != 540 || l.Bytes(Upstream, SourceCMR) != 500 {
		t.Fatalf("total %d", l.Total(Upstream))
	}
	if got := l.OverToday(Upstream); got != 0.04 {
		t.Fatalf("over today %v", got)
	}
	if !l.WithinCap(Balanced) {
		t.Fatal("4 % is within 平衡")
	}
	l.Add(Upstream, SourceP5, 1)
	if l.WithinCap(Balanced) || !l.WithinCap(Strong) || l.WithinCap(Off) {
		t.Fatal("caps")
	}
	if l.OverToday(Downstream) != 0 {
		t.Fatal("no payload: no fraction")
	}
	var nilLedger *Ledger
	nilLedger.Add(Upstream, SourceCMR, 1)
	if nilLedger.Total(Upstream) != 0 {
		t.Fatal("nil ledger counts")
	}
}

type fixedRelease time.Duration

func (f fixedRelease) Delay(time.Time, int) time.Duration { return time.Duration(f) }

func TestReleaseSourceIsClamped(t *testing.T) {
	for _, d := range []time.Duration{-time.Second, 0, 7 * time.Millisecond, time.Second} {
		line := NewDelayLineFrom(fixedRelease(d))
		line.Push(machineEpoch, []byte{1})
		at, ok := line.Next()
		want := machineEpoch.Add(min(max(d, 0), MaxRelease))
		if !ok || !at.Equal(want) {
			t.Fatalf("delay %v: released at %v, want %v", d, at.Sub(machineEpoch), want.Sub(machineEpoch))
		}
		line.Close()
	}
	if l := NewDelayLine(time.Hour, SeededRand(1)); l.src.(*UniformRelease).Max != MaxRelease {
		t.Fatal("uniform jitter beyond MaxRelease")
	}
}

// Review findings (WP-CMR adversarial review): each test fails on the first version of the runtime.

func TestFrontRunsAfterWeeksOfUptime(t *testing.T) {
	rt := NewRuntime(BuiltinClient(), SeededRand(1), machineEpoch, nil)
	for _, h := range []time.Duration{time.Hour, 337 * time.Hour, 720 * time.Hour, 24 * 365 * 10 * time.Hour} {
		n := 0
		rt.Dispatch(EvIdleEnd, ProfileStrong, machineEpoch.Add(h), Inputs{Room: 100, Silence: time.Minute}, func(Event) { n++ })
		if n == 0 {
			t.Fatalf("no after-idle episode %v after the tunnel came up", h)
		}
	}
	// A clock behind the epoch reads as the epoch.
	if rt.tick(machineEpoch.Add(-time.Hour)) != 1 {
		t.Fatal("tick before the epoch")
	}
}

func TestStaleGapFillerDoesNotSpin(t *testing.T) {
	m := Machine{Name: "no-fire", Side: SideClient, Profiles: 1, States: 1,
		Consts: [][]int64{{}, {}, {}}, GapFillers: []GapFiller{agfFiller()},
		Handlers: []Handler{{Event: EvRealSent, States: 1, Ops: []Op{{Code: OpGapReal}}}}}
	rt := NewRuntime(&Set{Side: SideClient, Machines: []Machine{m}}, SeededRand(2), machineEpoch, nil)
	for i := range 50 {
		now := machineEpoch.Add(time.Duration(i) * time.Second)
		rt.Dispatch(EvRealSent, ProfileBalanced, now, Inputs{}, func(Event) {})
		later := now.Add(time.Second - time.Millisecond)
		rt.Dispatch(EvTimer, ProfileBalanced, later, Inputs{}, func(Event) {})
		if d, ok := rt.Deadline(ProfileBalanced); ok && !d.After(later) {
			t.Fatalf("deadline %v is past after the timer ran", later.Sub(d))
		}
	}
}

func TestTimerFloor(t *testing.T) {
	m := Machine{Name: "fast-timer", Side: SideClient, Profiles: 1, States: 1, Consts: [][]int64{{}, {}, {}},
		Handlers: []Handler{
			{Event: EvCarrierUp, States: 1, Ops: []Op{{Code: OpTimer, A: Imm(1)}}},
			{Event: EvTimer, States: 1, Ops: []Op{{Code: OpTimer, A: Imm(1)}}},
		}}
	rt := NewRuntime(&Set{Side: SideClient, Machines: []Machine{m}}, SeededRand(2), machineEpoch, nil)
	now := machineEpoch
	rt.Dispatch(EvCarrierUp, ProfileBalanced, now, Inputs{}, func(Event) {})
	for range 5 {
		d, ok := rt.Deadline(ProfileBalanced)
		if !ok || d.Sub(now) < MinTimer {
			t.Fatalf("timer %v after now", d.Sub(now))
		}
		now = d
		rt.Dispatch(EvTimer, ProfileBalanced, now, Inputs{}, func(Event) {})
	}
}

// hostileSet is MaxSetMachines machines that each try to schedule and draw as much as the validator allows.
func hostileSet(side Side) *Set {
	set := &Set{Side: side}
	for i := range MaxSetMachines {
		ops := []Op{}
		for len(ops) < MaxOps-1 {
			ops = append(ops, Op{Code: OpOffsets, Kind: DistEmpirical, A: Const(0), B: Imm(0), C: Imm(100)})
		}
		ops = append(ops, Op{Code: OpEmit, A: Imm(0)})
		tab := Table{Edges: make([]time.Duration, MaxTableBins), Weights: make([]uint16, MaxTableBins)}
		for j := range tab.Edges {
			tab.Edges[j] = time.Duration(j+1) * time.Millisecond
		}
		tab.Weights[MaxTableBins-1] = 1
		consts := make([][]int64, side.profiles())
		for p := range consts {
			consts[p] = []int64{MaxEmit}
		}
		set.Machines = append(set.Machines, Machine{Name: fmt.Sprintf("hostile-%d", i), Side: side, Profiles: 1,
			States: 1, Consts: consts, Tables: []Table{tab},
			Handlers: []Handler{{Event: EvRealSent, States: 1, Ops: ops}}})
	}
	return set
}

func TestHostileSetIsBounded(t *testing.T) {
	set := hostileSet(SideRelay)
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	rt := NewRuntime(set, SeededRand(4), machineEpoch, nil)
	n := 0
	start := time.Now()
	rt.Dispatch(EvRealSent, ProfileBalanced, machineEpoch, Inputs{}, func(Event) { n++ })
	if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
		t.Logf("slow machine (race detector?): %v", elapsed)
	}
	if n > MaxEmit || rt.work > MaxWork {
		t.Fatalf("%d events, %d draws for one event", n, rt.work)
	}
}

// TestHostileWakesAreBounded: eight machines, each with two gap fillers at the shortest base, fillers that fire
// on every timer and re-arm on every dummy, and a timer at its floor, drive the engine's loop for one simulated
// second: the machines wake it at most once per MinWakeGap.
func TestHostileWakesAreBounded(t *testing.T) {
	filler := GapFiller{Base: MinWakeGap, Burst: []uint8{255, 1}, Gap: []uint8{255, 1}}
	set := &Set{Side: SideClient}
	for i := range MaxSetMachines {
		set.Machines = append(set.Machines, Machine{Name: fmt.Sprintf("waker-%d", i), Side: SideClient,
			Profiles: 1, States: 1, Consts: [][]int64{{}, {}, {}}, GapFillers: []GapFiller{filler, filler},
			Handlers: []Handler{
				{Event: EvRealSent, States: 1, Ops: []Op{{Code: OpGapReal, Kind: 0}, {Code: OpGapReal, Kind: 1}, {Code: OpTimer, A: Imm(1)}}},
				{Event: EvTimer, States: 1, Ops: []Op{
					{Code: OpGapFire, Kind: 0, A: Imm(0)}, {Code: OpGapFire, Kind: 1, A: Imm(0)},
					{Code: OpGapReal, Kind: 0}, {Code: OpGapReal, Kind: 1}, {Code: OpTimer, A: Imm(1)},
				}},
			}})
	}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	rt := NewRuntime(set, SeededRand(9), machineEpoch, nil)
	now := machineEpoch
	rt.Dispatch(EvRealSent, ProfileBalanced, now, Inputs{}, func(Event) {})
	wakes := 0
	for {
		d, ok := rt.Deadline(ProfileBalanced)
		if !ok || d.Sub(machineEpoch) > time.Second {
			break
		}
		if !d.After(now) && wakes > 0 {
			t.Fatalf("deadline %v not after the last wake %v", d.Sub(machineEpoch), now.Sub(machineEpoch))
		}
		now = d
		rt.Dispatch(EvTimer, ProfileBalanced, now, Inputs{}, func(Event) {})
		wakes++
	}
	if wakes == 0 || wakes > int(time.Second/MinWakeGap) {
		t.Fatalf("%d wakes in one second", wakes)
	}
	t.Logf("%d wakes in one second", wakes)
	// The floors themselves.
	bad := Machine{Name: "fast-filler", Side: SideClient, Profiles: 1, States: 1, Consts: [][]int64{{}, {}, {}},
		GapFillers: []GapFiller{{Base: 100 * time.Microsecond, Burst: []uint8{1, 1}, Gap: []uint8{1, 1}}},
		Handlers:   []Handler{{Event: EvRealSent, States: 1, Ops: []Op{{Code: OpGapReal}}}}}
	if bad.Validate() == nil {
		t.Fatal("gap filler below MinWakeGap accepted")
	}
	bad.GapFillers = []GapFiller{{Base: time.Millisecond, Burst: []uint8{1, 0}, Gap: []uint8{1, 1}}}
	if bad.Validate() == nil {
		t.Fatal("gap filler that never goes idle accepted")
	}
}

// TestBluntRateCapMatchesReference: a page load (dozens of new flows within a second, repeatedly) reaches blunt-v1's
// per-second cap (OpRate on BluntPerSecond) at both levels; the machine admits exactly the flows the v0
// FlowLimiter admits, with the same draws.
func TestBluntRateCapMatchesReference(t *testing.T) {
	for _, level := range []Level{Balanced, Strong} {
		p := Client(level, false, false)
		profile, _ := ClientProfile(level, false, false)
		for seed := uint64(1); seed <= 50; seed++ {
			r1, r2 := SeededRand(seed), SeededRand(seed)
			rt := NewRuntime(BuiltinClient(), r1, machineEpoch, nil)
			ref := &refClient{r: r2, state: NewState(), agf: NewAGF()}
			script := rand.New(rand.NewPCG(seed, 33))
			now := machineEpoch
			admitted, capped := 0, false
			for load := range 6 {
				now = now.Add(time.Duration(1+script.IntN(3)) * time.Second)
				perSecond := 0
				for flow := range 40 {
					now = now.Add(time.Duration(script.Int64N(int64(30 * time.Millisecond))))
					in := Inputs{Room: 1000, SRTT: 80 * time.Millisecond, InnerRTT: time.Duration(script.Int64N(int64(200 * time.Millisecond)))}
					var got []Event
					rt.Dispatch(EvFlowStart, profile, now, in, func(e Event) { got = append(got, e) })
					want := ref.dispatch(EvFlowStart, p, now, in)
					if g, w := eventsString(got), eventsString(want); g != w {
						t.Fatalf("level %d seed %d load %d flow %d: got %s want %s", level, seed, load, flow, g, w)
					}
					if len(want) > 0 {
						admitted++
						perSecond++
					}
					if perSecond >= p.BluntPerSecond {
						capped = true
					}
					if r1.Uint64() != r2.Uint64() {
						t.Fatalf("level %d seed %d: random sequences diverged", level, seed)
					}
				}
			}
			if !capped || admitted == 0 {
				t.Fatalf("level %d seed %d: the cap was never reached (%d admitted)", level, seed, admitted)
			}
			// At 强 every flow is blunted unless the cap refuses it: refusals prove the cap was exercised.
			if level == Strong && admitted >= 6*40 {
				t.Fatalf("seed %d: the cap refused nothing", seed)
			}
		}
	}
}

// TestTimerDispatchGate: the engine dispatches EvTimer on every step, not only at Deadline. Dispatching it every
// 50 µs for one simulated second to the hostile set of TestHostileWakesAreBounded runs machines at most once per
// MinWakeGap.
func TestTimerDispatchGate(t *testing.T) {
	filler := GapFiller{Base: MinWakeGap, Burst: []uint8{255, 1}, Gap: []uint8{255, 1}}
	set := &Set{Side: SideClient}
	for i := range MaxSetMachines {
		set.Machines = append(set.Machines, Machine{Name: fmt.Sprintf("waker-%d", i), Side: SideClient,
			Profiles: 1, States: 1, Consts: [][]int64{{}, {}, {}}, GapFillers: []GapFiller{filler, filler},
			Handlers: []Handler{
				{Event: EvRealSent, States: 1, Ops: []Op{{Code: OpGapReal, Kind: 0}, {Code: OpGapReal, Kind: 1}}},
				{Event: EvTimer, States: 1, Ops: []Op{
					{Code: OpGapFire, Kind: 0, A: Imm(0)}, {Code: OpGapFire, Kind: 1, A: Imm(0)},
					{Code: OpGapReal, Kind: 0}, {Code: OpGapReal, Kind: 1},
				}},
			}})
	}
	rt := NewRuntime(set, SeededRand(5), machineEpoch, nil)
	for i := range MaxSetMachines {
		// Stagger the machines so their deadlines interleave.
		rt.Dispatch(EvRealSent, ProfileBalanced, machineEpoch.Add(time.Duration(i)*100*time.Microsecond), Inputs{}, func(Event) {})
	}
	runs, last := 0, rt.lastWake
	for now := machineEpoch; now.Before(machineEpoch.Add(time.Second)); now = now.Add(50 * time.Microsecond) {
		rt.Dispatch(EvTimer, ProfileBalanced, now, Inputs{}, func(Event) {})
		if rt.lastWake != last {
			runs++
			last = rt.lastWake
		}
	}
	if runs == 0 || runs > int(time.Second/MinWakeGap) {
		t.Fatalf("%d timer runs in one second", runs)
	}
}

// drawOnlySet draws 100 offsets on every real packet and never schedules them.
func drawOnlySet() *Set {
	return &Set{Side: SideClient, Machines: []Machine{{Name: "draw-only", Side: SideClient, Profiles: 0b111, States: 1,
		Consts: [][]int64{{}, {}, {}},
		Handlers: []Handler{{Event: EvRealSent, States: 1, Ops: []Op{
			{Code: OpOffsets, Kind: DistUniform, A: Imm(100), B: Imm(0), C: Imm(0)},
		}}}}}}
}

// TestSimulateWorkCutoff: a set that only draws stops at simWorkPerEvent budgeted draws per trace event (plus the
// fixed MaxWork allowance), with WorkExceeded, although it schedules nothing; without the cut-off it would run all
// 20000 packets. The built-in machines never reach it, at any profile, trace length or seed.
func TestSimulateWorkCutoff(t *testing.T) {
	set := drawOnlySet()
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	r := SimulateBounded(set, 1, 20000, ProfileStrong, 0)
	if !r.Truncated || !r.WorkExceeded || r.Dummies != 0 || r.Real > (20000*simWorkPerEvent+MaxWork)/100+1 {
		t.Fatalf("draw-only set: %+v", r)
	}
	// The built-in machines never reach it, short traces included (their start and drain need up to 364 draws),
	// and a negative budget allows nothing scheduled.
	for _, p := range []Profile{ProfileBalanced, ProfileStrong, ProfileStrongExpensive} {
		for _, n := range []int{0, 1, 2, 3, 5, 10, 100, 1000} {
			for seed := uint64(1); seed <= 200; seed++ {
				if b := Simulate(BuiltinClient(), seed, n, p); b.Truncated {
					t.Fatalf("built-in machines stopped at profile %v, %d events, seed %d: %+v", p, n, seed, b)
				}
			}
		}
	}
	if b := Simulate(BuiltinClient(), 1, 20000, ProfileStrong); b.Truncated {
		t.Fatalf("built-in machines stopped: %+v", b)
	}
	if b := SimulateBounded(BuiltinClient(), 1, 1000, ProfileStrong, -1); !b.Truncated || b.WorkExceeded {
		t.Fatalf("negative budget: %+v", b)
	}
}
