package search

import (
	"encoding/json"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// constOf returns constant j of profile 1 (强) of machine name.
func constOf(set *cover.Set, name string, j int) int64 {
	for _, m := range set.Machines {
		if m.Name == name {
			return m.Consts[1][j]
		}
	}
	return -1
}

func TestSearchConvergesAndIsDeterministic(t *testing.T) {
	// A toy objective with a known optimum: front-v1's EpisodeMax (constant 3) at 300 instead of 100, within a
	// spread of 4.
	toy := Objective{Name: "toy", Evaluate: func(set *cover.Set) float64 {
		return math.Abs(float64(constOf(set, "front-v1", 3)) - 300)
	}}
	cfg := Config{Machines: []string{"front-v1"}, Spread: 4, Population: 24, Generations: 30, Seed: 7,
		Objectives: []Objective{toy}}
	a, err := Run(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Run(cfg)
	if got := constOf(a[0].Set, "front-v1", 3); math.Abs(float64(got)-300) > 15 {
		t.Fatalf("best EpisodeMax %d, want about 300", got)
	}
	for i := range a {
		if a[i].Scores[0] != b[i].Scores[0] {
			t.Fatal("not deterministic")
		}
	}
	for _, c := range a {
		if err := c.Set.Validate(); err != nil {
			t.Fatal(err)
		}
		if constOf(c.Set, "blunt-v1", 3) != constOf(cover.BuiltinClient(), "blunt-v1", 3) {
			t.Fatal("a machine outside the search changed")
		}
		if v := constOf(c.Set, "front-v1", 3); v < 25 || v > 400 {
			t.Fatalf("constant %d outside the spread", v)
		}
	}
}

func TestSearchParetoAndConstraints(t *testing.T) {
	// Two opposed objectives: fewer dummies, and episodes at least as long as the built-in ones.
	length := Objective{Name: "short-episodes", Evaluate: func(set *cover.Set) float64 {
		return -float64(constOf(set, "front-v1", 3))
	}}
	capMax := int64(150)
	res, err := Run(Config{Machines: []string{"front-v1"}, Spread: 2, Population: 16, Generations: 8, Seed: 1,
		Objectives:  []Objective{Overhead(3, 2000), length},
		Constraints: []Constraint{{Name: "cap", Hold: func(set *cover.Set) bool { return constOf(set, "front-v1", 3) <= capMax }}}})
	if err != nil {
		t.Fatal(err)
	}
	front := 0
	for _, c := range res {
		if constOf(c.Set, "front-v1", 3) > capMax {
			t.Fatal("constraint broken")
		}
		if c.Rank == 0 {
			front++
		}
	}
	if front < 2 {
		t.Fatalf("Pareto front of %d", front)
	}
	for i := 1; i < len(res); i++ {
		if res[i].Rank < res[i-1].Rank {
			t.Fatal("not sorted by front")
		}
	}
}

func TestSearchRefusesBadConfig(t *testing.T) {
	ok := []Objective{Overhead(1, 1000)}
	for name, cfg := range map[string]Config{
		"no objective":    {Spread: 2, Population: 8},
		"population":      {Spread: 2, Population: 2, Objectives: ok},
		"spread":          {Spread: 0.5, Population: 8, Objectives: ok},
		"unknown machine": {Spread: 2, Population: 8, Objectives: ok, Machines: []string{"nope"}},
	} {
		if _, err := Run(cfg); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestOverheadOfTruncatedRunIsUnfinished(t *testing.T) {
	set := &cover.Set{Side: cover.SideClient, Machines: []cover.Machine{{Name: "draw-only", Side: cover.SideClient,
		Profiles: 0b111, States: 1, Consts: [][]int64{{}, {}, {}},
		Handlers: []cover.Handler{{Event: cover.EvRealSent, States: 1, Ops: []cover.Op{
			{Code: cover.OpOffsets, Kind: cover.DistUniform, A: cover.Imm(100), B: cover.Imm(0), C: cover.Imm(0)},
		}}}}}}
	if v := Overhead(1, 5000).Evaluate(set); v != Unfinished {
		t.Fatalf("overhead %v of a run stopped at the work cut-off", v)
	}
}

// TestCrowdingWithUnfinished: a front holding an unfinished candidate keeps well-defined crowding distances (with
// +Inf scores the middle member's was NaN), the unfinished member is a boundary, and the finished members' distances
// are measured over the finished range (one Unfinished score would otherwise flatten them to about 0).
func TestCrowdingWithUnfinished(t *testing.T) {
	front := []*individual{{scores: []float64{1, 3}}, {scores: []float64{2, 2}}, {scores: []float64{3, 1.5}},
		{scores: []float64{Unfinished, 1}}}
	rankAndCrowd(front)
	for _, ind := range front {
		if math.IsNaN(ind.crowding) || ind.rank != 0 {
			t.Fatalf("crowding %v rank %d for %v", ind.crowding, ind.rank, ind.scores)
		}
		switch ind.scores[0] {
		case Unfinished:
			if !math.IsInf(ind.crowding, 1) {
				t.Fatalf("unfinished member's crowding %v", ind.crowding)
			}
		case 2: // Objective 0: (3-1)/(3-1) = 1; objective 1: (3-1.5)/(3-1) = 0.75.
			if math.Abs(ind.crowding-1.75) > 1e-9 {
				t.Fatalf("middle member's crowding %v, want 1.75", ind.crowding)
			}
		}
	}
	// An unfinished member in the middle of every other objective, all four on front 0: only the boundary rule
	// makes its crowding +Inf.
	front = []*individual{{scores: []float64{1, 3, 1}}, {scores: []float64{2, 2, 3}}, {scores: []float64{3, 1, 2}},
		{scores: []float64{Unfinished, 2.5, 1.5}}}
	rankAndCrowd(front)
	for _, ind := range front {
		if ind.rank != 0 {
			t.Fatalf("%v not on front 0", ind.scores)
		}
		if ind.scores[0] == Unfinished && !math.IsInf(ind.crowding, 1) {
			t.Fatalf("unfinished member in mid-range: crowding %v, want +Inf", ind.crowding)
		}
	}
	if _, err := json.Marshal(Unfinished); err != nil {
		t.Fatalf("Unfinished does not encode: %v", err)
	}
}

// TestInitialPopulationIsBounded: an objective finite only for the base leaves a smaller population instead of a
// search that never starts.
func TestInitialPopulationIsBounded(t *testing.T) {
	calls := 0
	onlyBase := Objective{Name: "only-base", Evaluate: func(*cover.Set) float64 {
		if calls++; calls == 1 {
			return 1
		}
		return math.Inf(1)
	}}
	done := make(chan error, 1)
	go func() {
		out, err := Run(Config{Objectives: []Objective{onlyBase}, Population: 8, Generations: 2, Spread: 2})
		if err == nil && len(out) != 1 {
			err = fmt.Errorf("%d candidates, want the base alone", len(out))
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return")
	}
}

// TestRunDropsNonFiniteScores: a candidate scoring ±Inf is discarded like one scoring NaN, and a base that would be
// discarded is an error rather than a nil member.
func TestRunDropsNonFiniteScores(t *testing.T) {
	inf := Objective{Name: "inf", Evaluate: func(*cover.Set) float64 { return math.Inf(1) }}
	if _, err := Run(Config{Objectives: []Objective{inf}, Population: 4, Spread: 2}); err == nil {
		t.Fatal("ran with a base scoring +Inf")
	}
	n := 0
	some := Objective{Name: "some", Evaluate: func(*cover.Set) float64 {
		if n++; n%2 == 0 {
			return math.Inf(1)
		}
		return float64(n)
	}}
	out, err := Run(Config{Objectives: []Objective{some}, Population: 6, Generations: 2, Spread: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range out {
		if math.IsInf(c.Scores[0], 0) {
			t.Fatalf("kept a non-finite score: %v", c.Scores)
		}
	}
}
