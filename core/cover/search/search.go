// Package search is the adversarial machine search of DESIGN15 I6 (WP-SEARCH): an in-house NSGA-II
// multi-objective evolutionary search over the constants of Cuven Machine Runtime machines. Each candidate is a
// client machine set whose constant tables are a mutation or crossover of its parents', checked by the compiled
// validator; objectives (all minimized) and hard constraints are pluggable, so the Adversary Lab's attackers
// (is-VPN, app-activity, website fingerprinting, rekey cadence; core/internal/advlab) plug in where they exist.
//
// The search is deterministic for a seed. It never reads user or owner traffic: its inputs are the synthetic bench
// of cover.Simulate and, through objectives, lab traces and public datasets whose licences allow it (D-28).
package search

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// Objective scores a candidate; lower is better.
type Objective struct {
	Name     string
	Evaluate func(set *cover.Set) float64
}

// Constraint is a hard constraint: a candidate that fails it is never kept, whatever it gains elsewhere (I6: the
// is-VPN score never worsens).
type Constraint struct {
	Name string
	Hold func(set *cover.Set) bool
}

// Config is one search.
type Config struct {
	// Base is the set whose machines' constants are searched (the built-in machines v1 by default).
	Base *cover.Set
	// Machines names the machines of Base whose constants mutate; the others stay as they are.
	Machines []string
	// Spread bounds every constant to [c/Spread, c·Spread] around its base value c (0 stays 0).
	Spread      float64
	Population  int
	Generations int
	Seed        uint64
	Objectives  []Objective
	Constraints []Constraint
}

// Candidate is one member of the final population.
type Candidate struct {
	Set    *cover.Set
	Scores []float64
	// Rank is its Pareto front (0: not dominated by any other candidate).
	Rank int
}

type individual struct {
	set      *cover.Set
	scores   []float64
	rank     int
	crowding float64
}

// Run searches and returns the final population, best fronts first. It fails on an invalid configuration, never
// on a bad candidate: those are discarded.
func Run(cfg Config) ([]Candidate, error) {
	if cfg.Base == nil {
		cfg.Base = cover.BuiltinClient()
	}
	switch {
	case len(cfg.Objectives) == 0:
		return nil, errors.New("search: no objective")
	case cfg.Population < 4 || cfg.Population > 1024 || cfg.Generations < 0 || cfg.Generations > 10_000:
		return nil, errors.New("search: population 4–1024, generations 0–10000")
	case !(cfg.Spread >= 1 && cfg.Spread <= 16):
		return nil, errors.New("search: spread 1–16")
	}
	if err := cfg.Base.Validate(); err != nil {
		return nil, err
	}
	for _, name := range cfg.Machines {
		if !slices.ContainsFunc(cfg.Base.Machines, func(m cover.Machine) bool { return m.Name == name }) {
			return nil, fmt.Errorf("search: no machine %q in the base set", name)
		}
	}
	r := rand.New(rand.NewPCG(cfg.Seed, 0x6936)) // "I6"
	s := &searcher{cfg: cfg, r: r}
	base := s.evaluate(clone(cfg.Base))
	if base == nil {
		return nil, errors.New("search: the base set fails a constraint or scores a non-finite value")
	}
	pop := []*individual{base}
	// As in the generations, a bounded number of attempts: an objective or constraint that discards nearly every
	// mutant leaves a smaller population rather than a search that never starts.
	for attempts := 0; len(pop) < cfg.Population && attempts < 20*cfg.Population; attempts++ {
		if ind := s.evaluate(s.mutate(cfg.Base, 0.5)); ind != nil {
			pop = append(pop, ind)
		}
	}
	rankAndCrowd(pop)
	for range cfg.Generations {
		children := make([]*individual, 0, cfg.Population)
		for attempts := 0; len(children) < cfg.Population && attempts < 20*cfg.Population; attempts++ {
			a, b := s.tournament(pop), s.tournament(pop)
			if child := s.evaluate(s.mutate(s.crossover(a.set, b.set), 0.2)); child != nil {
				children = append(children, child)
			}
		}
		pop = selectNext(append(pop, children...), cfg.Population)
	}
	slices.SortStableFunc(pop, func(a, b *individual) int {
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		return cmpFloat(b.crowding, a.crowding)
	})
	out := make([]Candidate, len(pop))
	for i, ind := range pop {
		out[i] = Candidate{Set: ind.set, Scores: ind.scores, Rank: ind.rank}
	}
	return out, nil
}

type searcher struct {
	cfg Config
	r   *rand.Rand
}

func (s *searcher) searched(name string) bool {
	return len(s.cfg.Machines) == 0 || slices.Contains(s.cfg.Machines, name)
}

// evaluate validates, checks the constraints and scores a candidate; nil when it is invalid or fails one.
func (s *searcher) evaluate(set *cover.Set) *individual {
	if set.Validate() != nil {
		return nil
	}
	for _, c := range s.cfg.Constraints {
		if !c.Hold(set) {
			return nil
		}
	}
	ind := &individual{set: set, scores: make([]float64, len(s.cfg.Objectives))}
	for i, o := range s.cfg.Objectives {
		v := o.Evaluate(set)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil // A non-finite score would make crowding distances NaN.
		}
		ind.scores[i] = v
	}
	return ind
}

func clone(set *cover.Set) *cover.Set {
	out := &cover.Set{Side: set.Side, Machines: make([]cover.Machine, len(set.Machines))}
	for i, m := range set.Machines {
		m.Consts = make([][]int64, len(set.Machines[i].Consts))
		for p, table := range set.Machines[i].Consts {
			m.Consts[p] = slices.Clone(table)
		}
		out.Machines[i] = m
	}
	return out
}

// mutate changes each searched constant with probability rate by a log-normal factor, within the spread around
// the base value.
func (s *searcher) mutate(parent *cover.Set, rate float64) *cover.Set {
	child := clone(parent)
	for i := range child.Machines {
		m := &child.Machines[i]
		if !s.searched(m.Name) {
			continue
		}
		base := s.cfg.Base.Machines[i].Consts
		for p := range m.Consts {
			for j := range m.Consts[p] {
				if base[p][j] == 0 || s.r.Float64() >= rate {
					continue
				}
				v := float64(m.Consts[p][j]) * math.Exp(0.3*s.r.NormFloat64())
				lo, hi := float64(base[p][j])/s.cfg.Spread, float64(base[p][j])*s.cfg.Spread
				m.Consts[p][j] = int64(math.Round(min(max(v, lo), min(hi, float64(cover.MaxConstValue)))))
			}
		}
	}
	return child
}

// crossover takes each searched constant from either parent.
func (s *searcher) crossover(a, b *cover.Set) *cover.Set {
	child := clone(a)
	for i := range child.Machines {
		if !s.searched(child.Machines[i].Name) {
			continue
		}
		for p := range child.Machines[i].Consts {
			for j := range child.Machines[i].Consts[p] {
				if s.r.IntN(2) == 0 {
					child.Machines[i].Consts[p][j] = b.Machines[i].Consts[p][j]
				}
			}
		}
	}
	return child
}

// tournament is NSGA-II's binary tournament: the better rank, then the larger crowding distance.
func (s *searcher) tournament(pop []*individual) *individual {
	a, b := pop[s.r.IntN(len(pop))], pop[s.r.IntN(len(pop))]
	if a.rank != b.rank {
		if a.rank < b.rank {
			return a
		}
		return b
	}
	if a.crowding >= b.crowding {
		return a
	}
	return b
}

func dominates(a, b *individual) bool {
	better := false
	for i := range a.scores {
		if a.scores[i] > b.scores[i] {
			return false
		}
		if a.scores[i] < b.scores[i] {
			better = true
		}
	}
	return better
}

// rankAndCrowd sorts pop into Pareto fronts and sets each member's crowding distance within its front.
func rankAndCrowd(pop []*individual) [][]*individual {
	var fronts [][]*individual
	dominatedBy := make([]int, len(pop))
	dominating := make([][]int, len(pop))
	var front []int
	for i := range pop {
		for j := range pop {
			if dominates(pop[i], pop[j]) {
				dominating[i] = append(dominating[i], j)
			} else if dominates(pop[j], pop[i]) {
				dominatedBy[i]++
			}
		}
		if dominatedBy[i] == 0 {
			front = append(front, i)
		}
	}
	for rank := 0; len(front) > 0; rank++ {
		members := make([]*individual, len(front))
		var next []int
		for k, i := range front {
			pop[i].rank = rank
			members[k] = pop[i]
			for _, j := range dominating[i] {
				if dominatedBy[j]--; dominatedBy[j] == 0 {
					next = append(next, j)
				}
			}
		}
		crowd(members)
		fronts = append(fronts, members)
		front = next
	}
	return fronts
}

func crowd(front []*individual) {
	for _, ind := range front {
		ind.crowding = 0
	}
	if len(front) == 0 {
		return
	}
	for o := range front[0].scores {
		slices.SortStableFunc(front, func(a, b *individual) int { return cmpFloat(a.scores[o], b.scores[o]) })
		// The range is over finished members; Unfinished ones count as boundaries, so one of them does not flatten
		// everyone else's distances.
		last := len(front) - 1
		for last > 0 && front[last].scores[o] == Unfinished {
			front[last].crowding = math.Inf(1)
			last--
		}
		lo, hi := front[0].scores[o], front[last].scores[o]
		front[0].crowding, front[last].crowding = math.Inf(1), math.Inf(1)
		if hi <= lo {
			continue
		}
		for k := 1; k < last; k++ {
			front[k].crowding += (front[k+1].scores[o] - front[k-1].scores[o]) / (hi - lo)
		}
	}
}

// selectNext keeps the best n of pop by front, then crowding.
func selectNext(pop []*individual, n int) []*individual {
	var next []*individual
	for _, front := range rankAndCrowd(pop) {
		if len(next)+len(front) <= n {
			next = append(next, front...)
			continue
		}
		slices.SortStableFunc(front, func(a, b *individual) int { return cmpFloat(b.crowding, a.crowding) })
		next = append(next, front[:n-len(next)]...)
		break
	}
	return next
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Overhead is the bench objective: dummies plus requested downstream envelopes per real packet at 强 on
// cover.Simulate's trace for seed. A run stopped at the work cut-off scores Unfinished.
func Overhead(seed uint64, packets int) Objective {
	return Objective{Name: "overhead", Evaluate: func(set *cover.Set) float64 {
		r := cover.Simulate(set, seed, packets, cover.ProfileStrong)
		if r.Truncated {
			return Unfinished
		}
		return float64(r.Dummies+r.Requested) / float64(max(r.Real, 1))
	}}
}

// Unfinished is the score of a run stopped at the work cut-off: worse than any finished candidate, and finite, so
// crowding distances and the JSON report stay well defined.
const Unfinished = math.MaxFloat64
