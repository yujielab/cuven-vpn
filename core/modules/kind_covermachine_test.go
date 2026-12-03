package modules

import (
	"math"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cover"
)

func TestCoverMachineKind(t *testing.T) {
	def := coverMachineDefinition()
	builtin, err := def.builtin()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EncodeCoverMachines(builtin.(*cover.Set))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := def.load(map[string][]byte{coverMachineFile: enc})
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []any{builtin, loaded} {
		for _, c := range def.cases {
			if err := def.checkCase(c); err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			if r := def.run(payload, c); !r.Pass {
				t.Fatalf("built-in machines fail %s: %s", c.Name, r.Output)
			}
		}
	}
	// A relay set, garbage and an oversized file are refused.
	relay, _ := cover.BuiltinRelay().Encode()
	for name, data := range map[string][]byte{"relay": relay, "garbage": []byte("CMR1 nope"), "large": make([]byte, 65<<10)} {
		if _, err := def.load(map[string][]byte{coverMachineFile: data}); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// A greedy set fails the overhead case.
	greedy := *builtin.(*cover.Set)
	greedy.Machines = append([]cover.Machine(nil), greedy.Machines...)
	front := greedy.Machines[0]
	front.Consts = [][]int64{append([]int64(nil), front.Consts[0]...), append([]int64(nil), front.Consts[1]...), append([]int64(nil), front.Consts[2]...)}
	for _, table := range front.Consts {
		table[0] = int64(cover.IdleEventFloor) // An episode after every second of silence.
		table[1] = 0
		table[2], table[3] = 1000, 1000
	}
	greedy.Machines[0] = front
	if err := greedy.Validate(); err != nil {
		t.Fatal(err)
	}
	if r := def.run(&greedy, def.cases[0]); r.Pass {
		t.Fatalf("greedy machines pass the overhead case: %s", r.Output)
	}
	bad := Case{Name: "x", Expect: expectOverhead, Trace: &TraceCase{Envelopes: 10}}
	if def.checkCase(bad) == nil {
		t.Fatal("short trace accepted")
	}
}

// TestCoverMachineFloodStopsEarly: a valid set that schedules as much as it may on every packet fails both cases
// at the shared scheduling budget, long before the end of its first run; a set that only draws fails at the work
// cut-off with its own output. Both are deterministic.
func TestCoverMachineFloodStopsEarly(t *testing.T) {
	flood := cover.Machine{Name: "flood", Side: cover.SideClient, Profiles: 0b111, States: 1,
		Consts: [][]int64{{cover.MaxEmit}, {cover.MaxEmit}, {cover.MaxEmit}},
		Handlers: []cover.Handler{{Event: cover.EvRealSent, States: 1, Ops: []cover.Op{
			{Code: cover.OpOffsets, Kind: cover.DistUniform, A: cover.Const(0), B: cover.Imm(0), C: cover.Imm(100)},
			{Code: cover.OpRequest, A: cover.Const(0), B: cover.Imm(100), C: cover.Imm(0)},
			{Code: cover.OpEmit, A: cover.Imm(0)},
		}}}}
	set := &cover.Set{Side: cover.SideClient, Machines: []cover.Machine{flood}}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	def := coverMachineDefinition()
	for _, c := range def.cases {
		if r := def.run(set, c); r.Pass || r.Output != coverOverBudget {
			t.Fatalf("flood on %s: %+v", c.Name, r)
		}
		budget := int(math.Ceil(c.Trace.Limit*float64(c.Trace.Envelopes)*coverCaseSeeds)) + 1
		profile := cover.ProfileStrong
		if c.Expect == expectOverheadBalanced {
			profile = cover.ProfileBalanced
		}
		if r := cover.SimulateBounded(set, c.Trace.Seed, c.Trace.Envelopes, profile, budget); !r.Truncated || r.Real > c.Trace.Envelopes/10 {
			t.Fatalf("flood's first run: %+v", r)
		}
	}
	drawOnly := &cover.Set{Side: cover.SideClient, Machines: []cover.Machine{{Name: "draw-only", Side: cover.SideClient,
		Profiles: 0b111, States: 1, Consts: [][]int64{{}, {}, {}},
		Handlers: []cover.Handler{{Event: cover.EvRealSent, States: 1, Ops: []cover.Op{
			{Code: cover.OpOffsets, Kind: cover.DistUniform, A: cover.Imm(100), B: cover.Imm(0), C: cover.Imm(0)},
		}}}}}}
	for _, c := range def.cases {
		if r := def.run(drawOnly, c); r.Pass || r.Output != coverOverWork {
			t.Fatalf("draw-only on %s: %+v", c.Name, r)
		}
	}
}

// TestCoverMachineBudgetExhaustedStops: when the runs so far used exactly the whole shared budget, the case stops
// before the next run (which would otherwise run with no scheduling cut-off, SimulateBounded's 0) and reports the
// budget. "once" schedules exactly one dummy per run; the budget, ceil(0.0007 × 1000 × 8) + 1 = 7, is used up after
// seven runs.
func TestCoverMachineBudgetExhaustedStops(t *testing.T) {
	once := cover.Machine{Name: "once", Side: cover.SideClient, Profiles: 0b111, States: 2,
		Consts: [][]int64{{}, {}, {}},
		Handlers: []cover.Handler{{Event: cover.EvCarrierUp, States: 1, Ops: []cover.Op{
			{Code: cover.OpOffsets, Kind: cover.DistUniform, A: cover.Imm(1), B: cover.Imm(0), C: cover.Imm(0)},
			{Code: cover.OpEmit, A: cover.Imm(0)},
			{Code: cover.OpGoto, A: cover.Imm(1)},
		}}}}
	set := &cover.Set{Side: cover.SideClient, Machines: []cover.Machine{once}}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	if r := cover.Simulate(set, 1, 1000, cover.ProfileStrong); r.Dummies+r.Requested != 1 {
		t.Fatalf("once schedules %d per run", r.Dummies+r.Requested)
	}
	c := Case{Expect: expectOverhead, Trace: &TraceCase{Seed: 1, Envelopes: 1000, Limit: 0.0007}}
	if r := runCoverMachines(set, c); r.Pass || r.Output != coverOverBudget {
		t.Fatalf("once: %+v", r)
	}
}
