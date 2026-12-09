package seq

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"testing"
)

// model draws one run of the own row and of the rival on a shared seed (lower or higher is better as the cell says).
type model struct {
	name          string
	higher        bool
	own, rival    func(r *rand.Rand) float64
	trueRel       float64 // the own row's true relative advantage (positive: better)
	nominalLeadOK bool    // a lead is a false decision (true advantage ≤ 0)
}

// simulate runs the sequential design (bar, d) and the fixed-n copy bar (n=10, two-sided 95 %) trials times.
func simulate(m model, bar Bar, d Design, trials int, seed uint64) (seqV, fixV map[string]float64, meanN float64) {
	r := rand.New(rand.NewPCG(seed, 1))
	seqV, fixV = map[string]float64{}, map[string]float64{}
	fixed := Design{Looks: []int{10}, Alpha: 0.025, Interim: 0.001, Margin: d.Margin}
	for range trials {
		var diffs, rivals []float64
		draw := func() {
			o, v := m.own(r), m.rival(r)
			dd := o - v
			if !m.higher {
				dd = -dd
			}
			diffs, rivals = append(diffs, dd), append(rivals, v)
		}
		pairs := func(n int) []Pairs {
			var s float64
			for _, v := range rivals[:n] {
				s += v
			}
			return []Pairs{{Rival: "r", Diffs: diffs[:n], Den: s / float64(n)}}
		}
		stopped := false
		for k, n := range d.Looks {
			for len(diffs) < n {
				draw()
			}
			if stop, v, _, _ := Decide(bar, d, k, pairs(n)); stop {
				seqV[v]++
				meanN += float64(n)
				stopped = true
				break
			}
		}
		if !stopped {
			panic("no stop")
		}
		for len(diffs) < 10 {
			draw()
		}
		_, v, _, _ := Decide(bar, fixed, 0, pairs(10))
		fixV[v]++
	}
	for k := range seqV {
		seqV[k] /= float64(trials)
	}
	for k := range fixV {
		fixV[k] /= float64(trials)
	}
	return seqV, fixV, meanN / float64(trials)
}

func normal(mean, sd float64) func(*rand.Rand) float64 {
	return func(r *rand.Rand) float64 { return mean + sd*r.NormFloat64() }
}

// tailed is base + noise, plus tail ms with probability p (a loss-critical packet's PTO).
func tailed(base, sd, p, tailLo, tailHi float64) func(*rand.Rand) float64 {
	return func(r *rand.Rand) float64 {
		v := base + sd*r.NormFloat64()
		if r.Float64() < p {
			v += tailLo + (tailHi-tailLo)*r.Float64()
		}
		return v
	}
}

var extended = Design{Looks: []int{4, 6, 8, 10, 20}, Alpha: 0.025, Interim: 0.001, Margin: 0.05}
var tailedDesign = Design{Looks: []int{10, 30, 45, 60}, Alpha: 0.025, Interim: 0.001, Margin: 0.05}

const trials = 20000

// The false-decision rates stay at or below the nominal 2.5 % one-sided level for smooth (normal) per-run values:
// a false lead at a true difference of 0, a false "behind" at 0, a false "not a lead" at a true +5 % and a false
// "not behind" at a true −5 % (the boundaries of each decision's hypothesis).
func TestFalseDecisionsAtMostNominal(t *testing.T) {
	const tol = 0.004 // Monte Carlo error at 20000 trials (3 SE at 2.5 %)
	for _, d := range []Design{Default, extended} {
		for _, cv := range []float64{2, 5, 10, 20} {
			null := model{own: normal(100, cv), rival: normal(100, cv), higher: true}
			s, _, _ := simulate(null, Solomon, d, trials, 1)
			if s["lead"] > 0.025+tol {
				t.Errorf("looks %v cv %g: false lead %.4f", d.Looks, cv, s["lead"])
			}
			s, _, _ = simulate(null, Rome, d, trials, 2)
			if s["behind"] > 0.025+tol {
				t.Errorf("looks %v cv %g: false behind %.4f", d.Looks, cv, s["behind"])
			}
			at5 := model{own: normal(105, cv), rival: normal(100, cv), higher: true}
			s, _, _ = simulate(at5, Solomon, d, trials, 3)
			if s["not a lead"]+s["behind"] > 0.025+tol {
				t.Errorf("looks %v cv %g: false not-a-lead at +5 %%: %.4f", d.Looks, cv, s["not a lead"]+s["behind"])
			}
			atm5 := model{own: normal(95, cv), rival: normal(100, cv), higher: true}
			s, _, _ = simulate(atm5, Rome, d, trials, 4)
			if s["not behind"]+s["lead"] > 0.025+tol {
				t.Errorf("looks %v cv %g: false not-behind at −5 %%: %.4f", d.Looks, cv, s["not behind"]+s["lead"])
			}
		}
	}
}

// TestReport prints the design's error rates, power and expected n against the fixed n=10 copy bar for the models
// the final run's cells resemble (go test -run TestReport -v ./internal/fieldlab/seq).
func TestReport(t *testing.T) {
	if os.Getenv("SEQ_REPORT") == "" {
		t.Skip("SEQ_REPORT=1 prints the report")
	}
	var b strings.Builder
	row := func(name string, bar Bar, d Design, m model, keys ...string) {
		s, f, n := simulate(m, bar, d, trials, 7)
		var parts []string
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %.1f %% (fixed n=10: %.1f %%)", k, 100*s[k], 100*f[k]))
		}
		fmt.Fprintf(&b, "| %s | %s | %v | %s | %.1f |\n", name, bar, d.Looks, strings.Join(parts, "; "), n)
	}
	b.WriteString("| Model | Bar | Looks | Decisions | Mean n |\n|---|---|---|---|---|\n")
	for _, cv := range []float64{5, 10} {
		c := fmt.Sprintf("normal, CV %g %%", cv)
		row(c+", no difference", Solomon, Default, model{own: normal(100, cv), rival: normal(100, cv), higher: true}, "lead", "not a lead", "undecided at cap")
		row(c+", no difference", Rome, Default, model{own: normal(100, cv), rival: normal(100, cv), higher: true}, "behind", "not behind", "undecided at cap")
		for _, eff := range []float64{3, 5, 10, 20, 30} {
			m := model{own: normal(100+eff, cv), rival: normal(100, cv), higher: true}
			row(fmt.Sprintf("%s, +%g %%", c, eff), Solomon, Default, m, "lead", "not a lead", "undecided at cap")
			row(fmt.Sprintf("%s, +%g %%", c, eff), Solomon, extended, m, "lead", "not a lead", "undecided at cap")
		}
	}
	// Zero-inflated, heavy-tailed differences (warm connect at loss, Solomon connect2 §6): the rival's runs carry
	// rare PTO tails, Solomon's do not. "Equal means" shifts Solomon up to the rival's mean.
	tuic := tailed(98, 3, 0.19, 100, 330)
	row("connect loss10 model: Solomon 87 vs TUIC (19 % tails)", Solomon, tailedDesign, model{own: normal(87, 3), rival: tuic}, "lead", "not a lead", "undecided at cap")
	row("connect loss10 model, equal means", Solomon, tailedDesign, model{own: normal(98+0.19*215, 3), rival: tuic}, "lead", "behind", "not a lead")
	row("connect loss10 model, equal means", Rome, tailedDesign, model{own: normal(98+0.19*215, 3), rival: tuic}, "behind", "not behind")
	tuic3 := tailed(83.5, 3, 0.05, 300, 360)
	row("connect loss3 model: Solomon 83.5 vs TUIC (5 % tails of +330)", Solomon, tailedDesign, model{own: normal(83.5, 3), rival: tuic3}, "lead", "not a lead", "undecided at cap")
	row("connect loss3 model, equal means", Rome, tailedDesign, model{own: normal(83.5+0.05*330, 3), rival: tuic3}, "behind", "not behind")
	row("connect loss3 model, equal means", Rome, Default, model{own: normal(83.5+0.05*330, 3), rival: tuic3}, "behind", "not behind")
	t.Log("\n" + b.String())
}
