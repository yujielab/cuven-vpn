package modules

import (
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
