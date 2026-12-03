//go:build advlab

package fingerprint

import (
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
)

// Classifier learns to tell class 1 from class 0 and scores new samples (higher: more likely class 1). It is the
// seam WP-LAB's classify package will fill; Logistic is the in-house one.
type Classifier interface {
	Fit(x [][]float64, y []int)
	Score(x []float64) float64
}

// Logistic is an L2-regularised logistic regression trained by batch gradient descent on standardised features.
type Logistic struct {
	Lambda     float64 // L2 strength (default 1)
	Iterations int     // default 400
	w          []float64
	b          float64
	mean, sd   []float64
}

func (l *Logistic) Fit(x [][]float64, y []int) {
	if l.Lambda == 0 {
		l.Lambda = 1
	}
	if l.Iterations == 0 {
		l.Iterations = 400
	}
	n, d := len(x), len(x[0])
	l.mean, l.sd = make([]float64, d), make([]float64, d)
	for j := range d {
		for i := range n {
			l.mean[j] += x[i][j]
		}
		l.mean[j] /= float64(n)
		for i := range n {
			l.sd[j] += (x[i][j] - l.mean[j]) * (x[i][j] - l.mean[j])
		}
		l.sd[j] = math.Sqrt(l.sd[j] / float64(n))
	}
	z := make([][]float64, n)
	for i := range n {
		z[i] = l.standardise(x[i])
	}
	l.w, l.b = make([]float64, d), 0
	rate := 0.5
	grad := make([]float64, d)
	for range l.Iterations {
		clear(grad)
		var gb float64
		for i := range n {
			e := sigmoid(dot(l.w, z[i])+l.b) - float64(y[i])
			for j := range d {
				grad[j] += e * z[i][j]
			}
			gb += e
		}
		for j := range d {
			l.w[j] -= rate * (grad[j]/float64(n) + l.Lambda*l.w[j]/float64(n))
		}
		l.b -= rate * gb / float64(n)
	}
}

func (l *Logistic) Score(x []float64) float64 { return dot(l.w, l.standardise(x)) + l.b }

func (l *Logistic) standardise(x []float64) []float64 {
	z := make([]float64, len(x))
	for j, v := range x {
		if l.sd[j] > 0 {
			z[j] = (v - l.mean[j]) / l.sd[j]
		}
	}
	return z
}

func sigmoid(v float64) float64 { return 1 / (1 + math.Exp(-v)) }

func dot(a, b []float64) float64 {
	var s float64
	for i := range a {
		s += a[i] * b[i]
	}
	return s
}

// Vectorise turns feature maps into dense rows over the union of their names (sorted), absent names as 0.
func Vectorise(samples []Features) (names []string, rows [][]float64) {
	seen := map[string]bool{}
	for _, s := range samples {
		for k := range s {
			if !seen[k] {
				seen[k] = true
				names = append(names, k)
			}
		}
	}
	slices.Sort(names)
	for _, s := range samples {
		row := make([]float64, len(names))
		for j, k := range names {
			row[j] = s[k]
		}
		rows = append(rows, row)
	}
	return names, rows
}

// AUC is the area under the ROC curve of scores for labels (Mann–Whitney, ties counted half).
func AUC(scores []float64, labels []int) float64 {
	idx := make([]int, len(scores))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return scores[idx[a]] < scores[idx[b]] })
	ranks := make([]float64, len(scores))
	for i := 0; i < len(idx); {
		j := i
		for j < len(idx) && scores[idx[j]] == scores[idx[i]] {
			j++
		}
		for k := i; k < j; k++ {
			ranks[idx[k]] = float64(i+j+1) / 2
		}
		i = j
	}
	var pos, neg, sum float64
	for i, y := range labels {
		if y == 1 {
			pos++
			sum += ranks[i]
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return math.NaN()
	}
	return (sum - pos*(pos+1)/2) / (pos * neg)
}

// Separability is the result of a cross-validated comparison of two sample sets.
type Separability struct {
	AUC        float64 // pooled out-of-fold AUC
	Low, High  float64 // 95 % bootstrap interval
	N0, N1     int
	Features   int
	TopWeights []string // the features that separate most (by |weight| of a fit on all data)
}

var errSamples = errors.New("fingerprint: each class needs at least 5 samples")

// Separate rates how well a classifier tells set a (class 0) from set b (class 1): stratified k-fold
// cross-validation (k = 5), the pooled out-of-fold AUC and a percentile bootstrap interval (1000 resamples). seed
// makes fold assignment and the bootstrap reproducible.
func Separate(a, b []Features, newClassifier func() Classifier, seed uint64) (Separability, error) {
	if len(a) < 5 || len(b) < 5 {
		return Separability{}, errSamples
	}
	all := append(slices.Clone(a), b...)
	names, rows := Vectorise(all)
	labels := make([]int, len(all))
	for i := len(a); i < len(all); i++ {
		labels[i] = 1
	}
	rng := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))
	const k = 5
	fold := make([]int, len(all))
	for class := range 2 {
		var members []int
		for i, y := range labels {
			if y == class {
				members = append(members, i)
			}
		}
		rng.Shuffle(len(members), func(i, j int) { members[i], members[j] = members[j], members[i] })
		for n, i := range members {
			fold[i] = n % k
		}
	}
	scores := make([]float64, len(all))
	for f := range k {
		var x [][]float64
		var y []int
		for i := range all {
			if fold[i] != f {
				x, y = append(x, rows[i]), append(y, labels[i])
			}
		}
		c := newClassifier()
		c.Fit(x, y)
		for i := range all {
			if fold[i] == f {
				scores[i] = c.Score(rows[i])
			}
		}
	}
	s := Separability{AUC: AUC(scores, labels), N0: len(a), N1: len(b), Features: len(names)}
	boot := make([]float64, 0, 1000)
	bs, bl := make([]float64, len(all)), make([]int, len(all))
	for range 1000 {
		for i := range all {
			j := rng.IntN(len(all))
			bs[i], bl[i] = scores[j], labels[j]
		}
		if v := AUC(bs, bl); !math.IsNaN(v) {
			boot = append(boot, v)
		}
	}
	slices.Sort(boot)
	s.Low, s.High = boot[len(boot)*25/1000], boot[len(boot)*975/1000-1]
	if l, ok := newClassifier().(*Logistic); ok {
		l.Fit(rows, labels)
		idx := make([]int, len(names))
		for i := range idx {
			idx[i] = i
		}
		sort.Slice(idx, func(x, y int) bool { return math.Abs(l.w[idx[x]]) > math.Abs(l.w[idx[y]]) })
		for _, i := range idx[:min(5, len(idx))] {
			s.TopWeights = append(s.TopWeights, names[i])
		}
	}
	return s, nil
}
