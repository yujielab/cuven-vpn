//go:build advlab

package classify

import (
	"errors"
	"math"
	"math/rand/v2"
	"slices"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Sample is one labelled feature vector; Y is 1 for the positive class (for example "Cuven").
type Sample struct {
	X []float64
	Y int
}

// Model is a binary classifier. Score returns larger values for the positive class.
type Model interface {
	Fit(train []Sample, seed uint64) error
	Score(x []float64) float64
}

// Logistic is L2-regularised logistic regression on standardised features, trained by full-batch gradient descent.
type Logistic struct {
	Lambda float64 // L2 weight; 0 selects 1e-3
	Epochs int     // 0 selects 1000
	mean   []float64
	scale  []float64
	w      []float64
	b      float64
}

func (m *Logistic) Fit(train []Sample, _ uint64) error {
	if len(train) == 0 {
		return errors.New("classify: no training data")
	}
	d := len(train[0].X)
	m.mean, m.scale = make([]float64, d), make([]float64, d)
	for _, s := range train {
		for j, v := range s.X {
			m.mean[j] += v
		}
	}
	for j := range m.mean {
		m.mean[j] /= float64(len(train))
	}
	for _, s := range train {
		for j, v := range s.X {
			m.scale[j] += (v - m.mean[j]) * (v - m.mean[j])
		}
	}
	for j := range m.scale {
		m.scale[j] = math.Sqrt(m.scale[j] / float64(len(train)))
		if m.scale[j] == 0 {
			m.scale[j] = 1
		}
	}
	lambda, epochs := m.Lambda, m.Epochs
	if lambda == 0 {
		lambda = 1e-3
	}
	if epochs == 0 {
		epochs = 1000
	}
	m.w, m.b = make([]float64, d), 0
	z := make([]float64, d)
	const rate = 0.5
	grad := make([]float64, d)
	for range epochs {
		clear(grad)
		gb := 0.0
		for _, s := range train {
			m.standardise(s.X, z)
			p := sigmoid(dot(m.w, z) + m.b)
			e := p - float64(s.Y)
			for j := range z {
				grad[j] += e * z[j]
			}
			gb += e
		}
		n := float64(len(train))
		for j := range m.w {
			m.w[j] -= rate * (grad[j]/n + lambda*m.w[j])
		}
		m.b -= rate * gb / n
	}
	return nil
}

func (m *Logistic) standardise(x, z []float64) {
	for j, v := range x {
		z[j] = (v - m.mean[j]) / m.scale[j]
	}
}

func (m *Logistic) Score(x []float64) float64 {
	z := make([]float64, len(x))
	m.standardise(x, z)
	return dot(m.w, z) + m.b
}

// Stumps is AdaBoost over decision stumps (one feature, one threshold): robust to unscaled features and
// nonlinear in each.
type Stumps struct {
	Rounds int // 0 selects 50
	stumps []stump
}

type stump struct {
	feature   int
	threshold float64
	sign      float64 // +1: x > threshold votes positive
	alpha     float64
}

func (s stump) vote(x []float64) float64 {
	if x[s.feature] > s.threshold {
		return s.sign
	}
	return -s.sign
}

func (m *Stumps) Fit(train []Sample, _ uint64) error {
	if len(train) == 0 {
		return errors.New("classify: no training data")
	}
	rounds := m.Rounds
	if rounds == 0 {
		rounds = 50
	}
	n, d := len(train), len(train[0].X)
	w := make([]float64, n)
	for i := range w {
		w[i] = 1 / float64(n)
	}
	y := func(i int) float64 { return float64(2*train[i].Y - 1) }
	order := make([]int, n)
	m.stumps = nil
	for range rounds {
		best := stump{}
		bestErr := math.Inf(1)
		for f := range d {
			for i := range order {
				order[i] = i
			}
			slices.SortFunc(order, func(a, b int) int {
				switch xa, xb := train[a].X[f], train[b].X[f]; {
				case xa < xb:
					return -1
				case xa > xb:
					return 1
				}
				return 0
			})
			// errPos: weighted error of "x > t votes positive" with t below every value.
			errPos := 0.0
			for i := range n {
				if train[i].Y == 0 {
					errPos += w[i]
				}
			}
			for k := 0; k < n; k++ {
				i := order[k]
				// Moving t past sample i: it now votes negative.
				errPos += w[i] * y(i)
				if k+1 < n && train[order[k+1]].X[f] == train[i].X[f] {
					continue
				}
				t := train[i].X[f]
				if k+1 < n {
					t = (t + train[order[k+1]].X[f]) / 2
				}
				for _, c := range []struct {
					e, sign float64
				}{{errPos, 1}, {1 - errPos, -1}} {
					if c.e < bestErr {
						bestErr, best = c.e, stump{feature: f, threshold: t, sign: c.sign}
					}
				}
			}
		}
		bestErr = min(max(bestErr, 1e-10), 1-1e-10)
		if bestErr >= 0.5 {
			break
		}
		best.alpha = 0.5 * math.Log((1-bestErr)/bestErr)
		m.stumps = append(m.stumps, best)
		total := 0.0
		for i := range n {
			w[i] *= math.Exp(-best.alpha * y(i) * best.vote(train[i].X))
			total += w[i]
		}
		for i := range w {
			w[i] /= total
		}
	}
	return nil
}

func (m *Stumps) Score(x []float64) float64 {
	s := 0.0
	for _, st := range m.stumps {
		s += st.alpha * st.vote(x)
	}
	return s
}

func sigmoid(z float64) float64 { return 1 / (1 + math.Exp(-z)) }

func dot(a, b []float64) float64 {
	s := 0.0
	for i := range a {
		s += a[i] * b[i]
	}
	return s
}

// AUC is the area under the ROC curve of scores against labels (Mann-Whitney, ties counted half). It is 0.5 for a
// classifier that cannot tell the classes apart.
func AUC(scores []float64, labels []int) float64 {
	type pair struct {
		s float64
		y int
	}
	ps := make([]pair, len(scores))
	for i := range scores {
		ps[i] = pair{scores[i], labels[i]}
	}
	slices.SortFunc(ps, func(a, b pair) int {
		switch {
		case a.s < b.s:
			return -1
		case a.s > b.s:
			return 1
		}
		return 0
	})
	var pos, neg, rankSum float64
	for i := 0; i < len(ps); {
		j := i
		for j < len(ps) && ps[j].s == ps[i].s {
			j++
		}
		rank := float64(i+j+1) / 2 // average rank, 1-based
		for k := i; k < j; k++ {
			if ps[k].y == 1 {
				pos++
				rankSum += rank
			} else {
				neg++
			}
		}
		i = j
	}
	if pos == 0 || neg == 0 {
		return 0.5
	}
	return (rankSum - pos*(pos+1)/2) / (pos * neg)
}

// Result is a cross-validated evaluation.
type Result struct {
	AUC, Lo, Hi float64 // the out-of-fold AUC and its 95 % bootstrap interval
	N           int
}

// CrossValidate trains a fresh model per fold (stratified k folds, seeded) and returns the out-of-fold AUC with a
// percentile bootstrap interval (boot resamples).
func CrossValidate(samples []Sample, newModel func() Model, folds, boot int, seed uint64) (Result, error) {
	rng := rand.New(rand.NewPCG(seed, seed^0x5bd1e995))
	var pos, neg []int
	for i, s := range samples {
		if s.Y == 1 {
			pos = append(pos, i)
		} else {
			neg = append(neg, i)
		}
	}
	if len(pos) < folds || len(neg) < folds {
		return Result{}, errors.New("classify: too few samples per class for the folds")
	}
	rng.Shuffle(len(pos), func(i, j int) { pos[i], pos[j] = pos[j], pos[i] })
	rng.Shuffle(len(neg), func(i, j int) { neg[i], neg[j] = neg[j], neg[i] })
	fold := make([]int, len(samples))
	for k, i := range pos {
		fold[i] = k % folds
	}
	for k, i := range neg {
		fold[i] = k % folds
	}
	scores := make([]float64, len(samples))
	for f := range folds {
		var train []Sample
		for i, s := range samples {
			if fold[i] != f {
				train = append(train, s)
			}
		}
		m := newModel()
		if err := m.Fit(train, seed+uint64(f)); err != nil {
			return Result{}, err
		}
		for i, s := range samples {
			if fold[i] == f {
				scores[i] = m.Score(s.X)
			}
		}
	}
	labels := make([]int, len(samples))
	for i, s := range samples {
		labels[i] = s.Y
	}
	r := Result{AUC: AUC(scores, labels), N: len(samples)}
	if boot > 0 {
		aucs := make([]float64, boot)
		bs, bl := make([]float64, len(samples)), make([]int, len(samples))
		for b := range boot {
			for i := range samples {
				k := rng.IntN(len(samples))
				bs[i], bl[i] = scores[k], labels[k]
			}
			aucs[b] = AUC(bs, bl)
		}
		slices.Sort(aucs)
		r.Lo, r.Hi = aucs[int(0.025*float64(boot))], aucs[int(0.975*float64(boot-1))]
	}
	return r, nil
}

// Samples labels traces: positive ones get Y = 1.
func Samples(f Features, positive, negative []*trace.Trace) []Sample {
	var out []Sample
	for _, t := range positive {
		out = append(out, Sample{X: f(t), Y: 1})
	}
	for _, t := range negative {
		out = append(out, Sample{X: f(t), Y: 0})
	}
	return out
}

// Battery is the lab's default set of models; an adversary uses the best of them.
var Battery = map[string]func() Model{
	"logistic": func() Model { return &Logistic{} },
	"stumps":   func() Model { return &Stumps{} },
}

// Best cross-validates every model of Battery (in name order) and returns the result with the highest AUC and its
// model's name. Taking the maximum on the same out-of-fold scores is the adversary's view and is optimistic by a
// little (about +0.01 to +0.02 under the null with two models); the interval does not include that.
func Best(samples []Sample, folds, boot int, seed uint64) (string, Result, error) {
	bestName, best := "", Result{AUC: -1}
	names := make([]string, 0, len(Battery))
	for name := range Battery {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		r, err := CrossValidate(samples, Battery[name], folds, boot, seed)
		if err != nil {
			return "", Result{}, err
		}
		if r.AUC > best.AUC {
			bestName, best = name, r
		}
	}
	return bestName, best, nil
}
