package solve

import (
	"math"
)

// lowerBound returns a lower bound on the optimum of the objective over all
// channels that post-process the bucket draw. It rests on the variational
// form I(C;W) >= sum_{c,w} p(c,w) log2 phi(c|w)/p(c), valid for every
// posterior phi: for a fixed phi the right side plus the padding price is
// linear in Q, so its minimum over Q picks, in each row, the output of least
// value. Any phi gives a valid bound; the work below only makes it tight.
//
// phi starts as the posterior of the current iterate smoothed by eps of the
// uniform row. Outputs the iterate barely uses have a degenerate posterior
// that would make them look falsely cheap, so for each output without
// unprocessed (non-bucket) mass phi is re-chosen to maximise the least margin
// of the rows that reach it over their current values, by mirror descent on
// the dual weights of those rows.
func (pr *problem) lowerBound(s *state, lambda, eps float64) float64 {
	nc := len(pr.classes)
	cond := make([][]float64, nc)
	pw := make([]float64, pr.n)
	fixedMass := make([]bool, pr.n)
	for c, cl := range pr.classes {
		cond[c] = make([]float64, pr.n)
		for _, a := range pr.fixed[c] {
			cond[c][a.Size] += a.P
			fixedMass[a.Size] = true
		}
		for _, rw := range pr.rowIn[c] {
			sup := pr.support[rw.row]
			u := eps / float64(len(sup))
			for k, w := range sup {
				cond[c][w] += float64(rw.p * (float64((1-eps)*s.q[rw.row][k]) + u))
			}
		}
		for w, v := range cond[c] {
			pw[w] += float64(cl.p * v)
		}
	}
	// a[r][c] = p(c) P(d_r|c), the weight of class c in row r.
	a := make([][]float64, len(pr.rows))
	for r := range a {
		a[r] = make([]float64, nc)
	}
	for c, cl := range pr.classes {
		for _, rw := range pr.rowIn[c] {
			a[rw.row][c] = float64(cl.p * rw.p)
		}
	}
	price := func(r, w int) float64 {
		return float64(float64(lambda*pr.pd[r]) * float64(w-pr.rows[r]) / pr.meanT)
	}
	// value of row r at output w for log ratios lr[c] = log2 phi(c|w)/p(c).
	value := func(r, w int, lr []float64) float64 {
		v := price(r, w)
		for c, x := range a[r] {
			if x != 0 {
				v += float64(x * lr[c])
			}
		}
		return v
	}
	lr := make([][]float64, pr.n) // per output, per class; nil where unused
	logRatio := func(w int) []float64 {
		out := make([]float64, nc)
		for c := range out {
			if cond[c][w] > 0 && pw[w] > 0 {
				out[c] = log2(cond[c][w] / pw[w])
			} else {
				out[c] = math.Inf(-1)
			}
		}
		return out
	}
	// Current value of each row.
	m := make([]float64, len(pr.rows))
	for r, sup := range pr.support {
		for k, w := range sup {
			if lr[w] == nil {
				lr[w] = logRatio(w)
			}
			m[r] += float64(s.q[r][k] * value(r, w, lr[w]))
		}
	}
	// Re-choose phi where a row falls below its current value.
	var reach []int
	for w := range pr.n {
		if lr[w] == nil || fixedMass[w] {
			continue
		}
		reach = reach[:0]
		low := false
		for r := range pr.rows {
			if pr.rows[r] <= w && w <= pr.limit {
				reach = append(reach, r)
				if value(r, w, lr[w]) < m[r] {
					low = true
				}
			}
		}
		if low {
			lr[w] = pr.bestPosterior(reach, a, m, w, price)
		}
	}
	var bound float64
	for c, cl := range pr.classes {
		for _, at := range pr.fixed[c] {
			if lr[at.Size] == nil {
				lr[at.Size] = logRatio(at.Size)
			}
			bound += float64(float64(cl.p*at.P) * lr[at.Size][c])
		}
	}
	for r, sup := range pr.support {
		best := math.Inf(1)
		for _, w := range sup {
			best = min(best, value(r, w, lr[w]))
		}
		bound += best
	}
	return bound
}

// bestPosterior returns log2 phi(c)/p(c) for a posterior phi at output w that
// approximately maximises min over rows r in reach of value_r(w) - m[r]. It
// minimises the convex dual g(mu) = sum_c A_c log2(A_c/S) + sum_r mu_r e_r,
// A_c = sum_r mu_r a[r][c], over row weights mu by exponentiated gradient and
// keeps the best primal posterior A/S seen.
func (pr *problem) bestPosterior(reach []int, a [][]float64, m []float64, w int, price func(r, w int) float64) []float64 {
	nc := len(pr.classes)
	logP := make([]float64, nc)
	for c, cl := range pr.classes {
		logP[c] = log2(cl.p)
	}
	e := make([]float64, len(reach))
	for i, r := range reach {
		e[i] = price(r, w) - m[r]
		for c, x := range a[r] {
			if x != 0 {
				e[i] -= float64(x * logP[c])
			}
		}
	}
	mu := make([]float64, len(reach))
	for i := range mu {
		mu[i] = 1 / float64(len(mu))
	}
	phi := make([]float64, nc)
	grad := make([]float64, len(reach))
	best := math.Inf(-1)
	bestLR := make([]float64, nc)
	const mix = 1e-12 // keeps every class possible, so no row is -inf
	for range 300 {
		var total float64
		for c := range phi {
			phi[c] = 0
			for i, r := range reach {
				phi[c] += float64(mu[i] * a[r][c])
			}
			total += phi[c]
		}
		for c := range phi {
			phi[c] = float64((1-mix)*phi[c]/total) + mix/float64(nc)
		}
		worst, scale := math.Inf(1), 0.0
		for i, r := range reach {
			g := e[i]
			for c, x := range a[r] {
				if x != 0 {
					g += float64(x * log2(phi[c]))
				}
			}
			grad[i] = g
			worst = min(worst, g)
			scale = max(scale, math.Abs(g))
		}
		if worst > best {
			best = worst
			for c := range phi {
				bestLR[c] = log2(phi[c]) - logP[c]
			}
		}
		if worst >= 0 || scale == 0 {
			break
		}
		eta := 2 / scale
		var sum float64
		for i := range mu {
			mu[i] = float64(mu[i] * expClamp(-float64(eta*(grad[i]-worst))))
			mu[i] = max(mu[i], 1e-300)
			sum += mu[i]
		}
		for i := range mu {
			mu[i] /= sum
		}
	}
	return bestLR
}
