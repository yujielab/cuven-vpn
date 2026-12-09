// Package seq is the final run's adaptive n: a group-sequential design for the copy bars' paired comparisons. An own
// row's cell is looked at after a fixed number of kept runs (Design.Looks); at each look every comparison against a
// rival is tested at that look's one-sided level, and the cell stops once the bar's question is decided.
//
// The levels are Haybittle–Peto style: every look before the last tests at Interim (0.001 one-sided), the last at
// Alpha minus what the earlier looks spent. By the union bound (Bonferroni over looks), the chance of a wrong
// decision of each kind over all looks is at most Alpha (0.025 one-sided, the error of a two-sided 95 % interval),
// whatever the correlation between looks, as long as each look's test holds its level. The test at a look is the
// copy bar's: the paired mean difference over the rival's mean, with a Student-t interval at the look's level.
//
// Decisions per rival (Margin 0.05, the bar's 5 %):
//
//	lead        the interval excludes 0 and the estimate is ≥ Margin better
//	behind      the interval excludes 0 and the estimate is ≥ Margin worse
//	not a lead  (Solomon's bar) the interval's upper end is below +Margin: a lead of ≥ 5 % is ruled out
//	not behind  (Rome's bar) the interval's lower end is above −Margin: being 5 % behind is ruled out
//	open        none of these yet
//
// A look with fewer than 2 pairs, or pairs whose differences are all equal (no spread, so no interval), decides
// nothing. Stopping early for "not a lead" is futility: it can only lower the chance of a false lead.
package seq

import (
	"fmt"
	"math"
	"sync"
)

// Bar is which copy bar a row answers to.
type Bar string

const (
	// Solomon's bar: a lead of ≥ 5 % against every rival (so against the best of them).
	Solomon Bar = "solomon"
	// Rome's bar: not behind either Hysteria 2 row, and ahead where it is.
	Rome Bar = "rome"
)

// Design is the looks and the error spent at each.
type Design struct {
	// Looks are the own row's kept runs at each look, ascending; the last is the cap.
	Looks []int
	// Alpha is the one-sided error per kind of decision over all looks; Interim the one-sided level of each look
	// before the last. The last look tests at Alpha − Interim × (len(Looks) − 1).
	Alpha, Interim float64
	// Margin is the bar's relative threshold (0.05).
	Margin float64
}

// Default is the design for a cell whose per-run differences are smooth (goodput, CPU, memory, latency under load):
// looks at 4, 6, 8 and 10 kept runs, the saved rival rows' n.
var Default = Design{Looks: []int{4, 6, 8, 10}, Alpha: 0.025, Interim: 0.001, Margin: 0.05}

// Validate refuses a design whose interim looks spend all of Alpha.
func (d Design) Validate() error {
	if len(d.Looks) == 0 {
		return fmt.Errorf("no looks")
	}
	for i := 1; i < len(d.Looks); i++ {
		if d.Looks[i] <= d.Looks[i-1] {
			return fmt.Errorf("looks %v not ascending", d.Looks)
		}
	}
	if d.Looks[0] < 2 {
		return fmt.Errorf("first look %d < 2", d.Looks[0])
	}
	if d.AlphaAt(len(d.Looks)-1) <= 0 || d.Interim <= 0 {
		return fmt.Errorf("looks %v at %g each leave nothing of %g for the last", d.Looks, d.Interim, d.Alpha)
	}
	return nil
}

// AlphaAt is look k's one-sided level.
func (d Design) AlphaAt(k int) float64 {
	if k < len(d.Looks)-1 {
		return d.Interim
	}
	return d.Alpha - d.Interim*float64(len(d.Looks)-1)
}

// Cap is the last look.
func (d Design) Cap() int { return d.Looks[len(d.Looks)-1] }

// Pairs are one rival's paired differences: Diffs oriented so that positive means the own row is better, Den the
// rival's mean over the same pairs (the copy bar's relative scale).
type Pairs struct {
	Rival string
	Diffs []float64
	Den   float64
}

// Comparison is one rival's state at a look.
type Comparison struct {
	Rival string  `json:"rival"`
	Pairs int     `json:"pairs"`
	Rel   float64 `json:"rel"`
	Lo    float64 `json:"lo"`
	Hi    float64 `json:"hi"`
	// Alpha is the one-sided level of [Lo, Hi].
	Alpha   float64 `json:"alpha"`
	Outcome string  `json:"outcome"`
}

// Interval is the relative paired mean and its interval at one-sided level alpha (ok false: no interval).
func Interval(diffs []float64, den, alpha float64) (rel, lo, hi float64, ok bool) {
	n := len(diffs)
	if n < 2 || den == 0 {
		return 0, 0, 0, false
	}
	var m, ss float64
	for _, d := range diffs {
		m += d
	}
	m /= float64(n)
	for _, d := range diffs {
		ss += (d - m) * (d - m)
	}
	sd := math.Sqrt(ss / float64(n-1))
	den = math.Abs(den)
	if sd == 0 {
		return m / den, m / den, m / den, false
	}
	half := tq(1-alpha, n-1) * sd / math.Sqrt(float64(n))
	return m / den, (m - half) / den, (m + half) / den, true
}

// Judge tests one rival at level alpha for bar.
func Judge(bar Bar, p Pairs, alpha, margin float64) Comparison {
	c := Comparison{Rival: p.Rival, Pairs: len(p.Diffs), Alpha: alpha, Outcome: "open"}
	rel, lo, hi, ok := Interval(p.Diffs, p.Den, alpha)
	c.Rel, c.Lo, c.Hi = rel, lo, hi
	if !ok {
		return c
	}
	switch {
	case lo > 0 && rel >= margin:
		c.Outcome = "lead"
	case hi < 0 && rel <= -margin:
		c.Outcome = "behind"
	case bar == Solomon && hi < margin:
		c.Outcome = "not a lead"
	case bar == Rome && lo > -margin:
		c.Outcome = "not behind"
	}
	return c
}

// Decide looks at look k (the own row has reached d.Looks[k] kept runs). It returns whether the cell stops, the
// bar's verdict when it does ("lead", "behind", "not a lead", "not behind", "undecided at cap"), every rival's
// comparison, and the rivals still open (those that need more pairs).
func Decide(bar Bar, d Design, k int, rivals []Pairs) (stop bool, verdict string, cmp []Comparison, open []string) {
	alpha := d.AlphaAt(k)
	lead, settled := 0, 0
	behind, notLead := false, false
	for _, p := range rivals {
		c := Judge(bar, p, alpha, d.Margin)
		cmp = append(cmp, c)
		switch c.Outcome {
		case "lead":
			lead++
			settled++
		case "behind":
			behind = true
		case "not a lead":
			notLead = true
		case "not behind":
			settled++
		default:
			open = append(open, p.Rival)
		}
	}
	last := k == len(d.Looks)-1
	switch {
	case len(rivals) == 0:
		return true, "n/a (no rival)", cmp, nil
	case behind:
		return true, "behind", cmp, open
	case bar == Solomon && notLead:
		return true, "not a lead", cmp, open
	case bar == Solomon && lead == len(rivals):
		return true, "lead", cmp, nil
	case bar == Rome && settled == len(rivals) && lead == len(rivals):
		return true, "lead", cmp, nil
	case bar == Rome && settled == len(rivals):
		return true, "not behind", cmp, nil
	case last:
		return true, "undecided at cap", cmp, open
	}
	return false, "", cmp, open
}

var tqCache sync.Map // [p, df] → quantile

func tq(p float64, df int) float64 {
	type key struct {
		p  float64
		df int
	}
	if v, ok := tqCache.Load(key{p, df}); ok {
		return v.(float64)
	}
	v := TQuantile(p, df)
	tqCache.Store(key{p, df}, v)
	return v
}

// TQuantile is the p quantile of Student's t with df degrees of freedom.
func TQuantile(p float64, df int) float64 {
	if p <= 0 || p >= 1 || df < 1 {
		return math.NaN()
	}
	if p < 0.5 {
		return -TQuantile(1-p, df)
	}
	lo, hi := 0.0, 1.0
	for TCDF(hi, df) < p {
		hi *= 2
	}
	for range 200 {
		mid := (lo + hi) / 2
		if TCDF(mid, df) < p {
			lo = mid
		} else {
			hi = mid
		}
	}
	return (lo + hi) / 2
}

// TCDF is Student's t distribution function.
func TCDF(t float64, df int) float64 {
	v := float64(df)
	x := v / (v + t*t)
	tail := 0.5 * betaInc(v/2, 0.5, x)
	if t > 0 {
		return 1 - tail
	}
	return tail
}

// betaInc is the regularized incomplete beta function I_x(a, b) (Numerical Recipes' continued fraction).
func betaInc(a, b, x float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	la, _ := math.Lgamma(a + b)
	lb, _ := math.Lgamma(a)
	lc, _ := math.Lgamma(b)
	front := math.Exp(la - lb - lc + a*math.Log(x) + b*math.Log(1-x))
	if x < (a+1)/(a+b+2) {
		return front * betaCF(a, b, x) / a
	}
	return 1 - front*betaCF(b, a, 1-x)/b
}

func betaCF(a, b, x float64) float64 {
	const tiny = 1e-300
	c, d := 1.0, 1-(a+b)*x/(a+1)
	if math.Abs(d) < tiny {
		d = tiny
	}
	d = 1 / d
	h := d
	for m := 1; m <= 300; m++ {
		fm := float64(m)
		num := fm * (b - fm) * x / ((a + 2*fm - 1) * (a + 2*fm))
		d = 1 + num*d
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1 + num/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1 / d
		h *= d * c
		num = -(a + fm) * (a + b + fm) * x / ((a + 2*fm) * (a + 2*fm + 1))
		d = 1 + num*d
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1 + num/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1 / d
		del := d * c
		h *= del
		if math.Abs(del-1) < 1e-14 {
			break
		}
	}
	return h
}
