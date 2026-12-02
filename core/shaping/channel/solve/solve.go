package solve

import (
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/yujielab/cuven-vpn/core/internal/detmath"
)

// Options control one solve.
type Options struct {
	// Lambda prices padding: the objective is I(T;W) in bits plus Lambda
	// times the added padding fraction (E[W]-E[D]) / E[T].
	Lambda float64
	// MaxIter bounds mirror-descent iterations (0: 20,000).
	MaxIter int
	// Tol stops once the dual gap, an upper bound on the distance to the
	// optimum of the objective, falls below it (0: 1e-4 bit). A solve whose
	// objective stalls also stops; Result.Gap says how far it may be.
	Tol float64
}

// Result is a solved channel with its certificate.
type Result struct {
	Channel Channel
	Lambda  float64
	// Objective is I(T;W) + Lambda * (PadW - PadD), in bits.
	Objective float64
	// Gap bounds Objective minus the optimum over every channel that
	// post-processes the bucket draw with outputs in Alphabet(limit) (a
	// variational dual bound); channels with other outputs (which runtime
	// tables cannot express) are not covered. Because the
	// objective is a Lagrangian, no such channel adding at most as much
	// padding leaks less than Report.IW - Gap.
	Gap        float64
	Iterations int
	Report     Report
}

// class is a set of true lengths sharing one draw distribution; T reaches W
// only through D, so I(T;W) = I(class;W).
type class struct {
	p    float64
	draw []Atom
}

// problem is the solver's view of one prior at one limit.
type problem struct {
	limit   int
	n       int
	classes []class
	meanT   float64
	rows    []int     // bucket draws with positive probability, ascending
	pd      []float64 // probability of each row's draw
	support [][]int   // outputs of each row
	// rowIn[c] lists (row index, P(d|c)) pairs for class c.
	rowIn [][]rowWeight
	// fixed[c] is the part of p(w|c) from draws without a row (identity).
	fixed [][]Atom
}

type rowWeight struct {
	row int
	p   float64
}

func newProblem(prior Prior, limit int) (*problem, error) {
	p, err := prior.Normalize(limit)
	if err != nil {
		return nil, err
	}
	pr := &problem{limit: limit, n: limit + 1}
	buckets := DrawClasses(limit)
	pdMap := map[int]float64{}
	index := map[string]int{}
	for _, t := range p {
		pr.meanT += float64(t.P * float64(t.Size))
		draw := Draw(t.Size, limit)
		key := fmt.Sprint(draw)
		if i, ok := index[key]; ok {
			pr.classes[i].p += t.P
		} else {
			index[key] = len(pr.classes)
			pr.classes = append(pr.classes, class{p: t.P, draw: draw})
		}
		for _, d := range draw {
			if slices.Contains(buckets, d.Size) {
				pdMap[d.Size] += float64(t.P * d.P)
			}
		}
	}
	for _, d := range buckets {
		if pdMap[d] > 0 {
			pr.rows = append(pr.rows, d)
			pr.pd = append(pr.pd, pdMap[d])
			pr.support = append(pr.support, Support(d, limit))
		}
	}
	pr.rowIn = make([][]rowWeight, len(pr.classes))
	pr.fixed = make([][]Atom, len(pr.classes))
	for ci, c := range pr.classes {
		for _, d := range c.draw {
			if r := slices.Index(pr.rows, d.Size); r >= 0 {
				pr.rowIn[ci] = append(pr.rowIn[ci], rowWeight{r, d.P})
			} else {
				pr.fixed[ci] = append(pr.fixed[ci], d)
			}
		}
	}
	return pr, nil
}

// state holds the working arrays of one solve.
type state struct {
	q    [][]float64 // q[r][k]: probability of support[r][k] given rows[r]
	cond [][]float64 // cond[c][w]: p(w | class c), dense
	pw   []float64
	grad [][]float64
}

func (pr *problem) newState(init Channel) *state {
	s := &state{
		q:    make([][]float64, len(pr.rows)),
		grad: make([][]float64, len(pr.rows)),
		cond: make([][]float64, len(pr.classes)),
		pw:   make([]float64, pr.n),
	}
	for r, sup := range pr.support {
		s.q[r] = make([]float64, len(sup))
		s.grad[r] = make([]float64, len(sup))
		if row, ok := init.Rows[pr.rows[r]]; ok && init.Limit == pr.limit {
			// Warm start, mixed with uniform so every output stays reachable.
			for _, a := range row {
				if k := slices.Index(sup, a.Size); k >= 0 {
					s.q[r][k] = float64(0.99 * a.P)
				}
			}
			for k := range s.q[r] {
				s.q[r][k] += 0.01 / float64(len(sup))
			}
			normalize(s.q[r])
			continue
		}
		for k := range s.q[r] {
			s.q[r][k] = 1 / float64(len(sup))
		}
	}
	for c := range pr.classes {
		s.cond[c] = make([]float64, pr.n)
	}
	return s
}

// qFloor keeps every output of a row reachable: an output whose probability
// underflowed to zero could never be revived by a multiplicative update, and
// the optimum lies in the interior along such directions.
const qFloor = 1e-150

func floor(v []float64) {
	changed := false
	for i, x := range v {
		if x < qFloor {
			v[i] = qFloor
			changed = true
		}
	}
	if changed {
		normalize(v)
	}
}

func normalize(v []float64) {
	var sum float64
	for _, x := range v {
		sum += x
	}
	for i := range v {
		v[i] /= sum
	}
}

// forward fills cond and pw from q.
func (pr *problem) forward(s *state) {
	clear(s.pw)
	for c, cl := range pr.classes {
		cond := s.cond[c]
		clear(cond)
		for _, a := range pr.fixed[c] {
			cond[a.Size] += a.P
		}
		for _, rw := range pr.rowIn[c] {
			for k, w := range pr.support[rw.row] {
				cond[w] += float64(rw.p * s.q[rw.row][k])
			}
		}
		for w, v := range cond {
			if v != 0 {
				s.pw[w] += float64(cl.p * v)
			}
		}
	}
}

// objective returns I(class;W) and the padding fraction added above D.
func (pr *problem) objective(s *state) (info, pad float64) {
	var hw, hwc float64
	for _, v := range s.pw {
		hw += plog2(v)
	}
	for c, cl := range pr.classes {
		var h float64
		for _, v := range s.cond[c] {
			h += plog2(v)
		}
		hwc += float64(cl.p * h)
	}
	for r, sup := range s.q {
		for k, q := range sup {
			pad += float64(float64(pr.pd[r]*q) * float64(pr.support[r][k]-pr.rows[r]))
		}
	}
	return max(hw-hwc, 0), pad / pr.meanT
}

// minLogRatio bounds log2(p(w|c)/p(w)) below where an output has underflowed.
const minLogRatio float64 = -200

// gradient fills s.grad with the full gradient of the objective.
func (pr *problem) gradient(s *state, lambda float64) {
	for r, sup := range pr.support {
		g := s.grad[r]
		for k, w := range sup {
			g[k] = float64(float64(lambda*pr.pd[r]) * float64(w-pr.rows[r]) / pr.meanT)
		}
	}
	for c, cl := range pr.classes {
		for _, rw := range pr.rowIn[c] {
			scale := float64(cl.p * rw.p)
			g := s.grad[rw.row]
			for k, w := range pr.support[rw.row] {
				ratio := minLogRatio
				switch pc, pw := s.cond[c][w], s.pw[w]; {
				case pc > 0 && pw > 0:
					ratio = max(log2(pc/pw), minLogRatio)
				case pw == 0:
					// Limit along this row of a fresh output.
					ratio = log2(rw.p / pr.pd[rw.row])
				}
				g[k] += float64(scale * ratio)
			}
		}
	}
}

// Solve finds the channel minimising I(T;W) + Lambda * padding for prior at
// limit by exponentiated-gradient mirror descent over the rows Q(.|d). The
// objective is convex in Q (mutual information is convex in the channel and
// W's channel from T is linear in Q), so a dual bound certifies the
// result (see Result.Gap). Rows of draws the prior never produces are left out (identity).
func Solve(prior Prior, limit int, opt Options) (Result, error) {
	return solveFrom(prior, limit, opt, Channel{})
}

func solveFrom(prior Prior, limit int, opt Options, init Channel) (Result, error) {
	if math.IsNaN(opt.Lambda) || opt.Lambda < 0 || math.IsInf(opt.Lambda, 0) {
		return Result{}, errors.New("solve: lambda must be finite and non-negative")
	}
	if limit > maxLimit {
		return Result{}, fmt.Errorf("solve: limit %d above %d", limit, maxLimit)
	}
	pr, err := newProblem(prior, limit)
	if err != nil {
		return Result{}, err
	}
	maxIter, tol := opt.MaxIter, opt.Tol
	if maxIter <= 0 {
		maxIter = 20000
	}
	if tol <= 0 {
		tol = 1e-4
	}
	s := pr.newState(init)
	pr.forward(s)
	info, pad := pr.objective(s)
	f := info + float64(opt.Lambda*pad)
	eta := 2.0
	prev := make([][]float64, len(s.q))
	for r := range s.q {
		prev[r] = make([]float64, len(s.q[r]))
	}
	res := Result{Lambda: opt.Lambda}
	var gap float64
	lastF := math.Inf(1)
	for it := 1; ; it++ {
		pr.gradient(s, opt.Lambda)
		res.Iterations = it
		if it%50 == 1 || it >= maxIter {
			stalled := lastF-f < stallBelow
			lastF = f
			if gap = pr.dualGap(s, opt.Lambda, f); gap <= tol || stalled || it >= maxIter {
				break
			}
		}
		for r := range s.q {
			copy(prev[r], s.q[r])
		}
		for {
			for r, g := range s.grad {
				lo := slices.Min(g) / pr.pd[r]
				for k, v := range g {
					s.q[r][k] = float64(prev[r][k] * detmath.Exp(-min(float64(eta*(v/pr.pd[r]-lo)), 700)))
				}
				normalize(s.q[r])
				floor(s.q[r])
			}
			pr.forward(s)
			ni, np := pr.objective(s)
			nf := ni + float64(opt.Lambda*np)
			if nf <= f+1e-15 || eta < 1e-9 {
				f = nf
				eta = min(eta*1.25, 64)
				break
			}
			eta /= 2
		}
	}
	info, pad = pr.objective(s)
	res.Objective = info + float64(opt.Lambda*pad)
	res.Gap = gap
	res.Channel = pr.channel(s)
	res.Report, err = Evaluate(prior, res.Channel)
	return res, err
}

// stallBelow ends a solve whose objective improved less than this, in bits,
// over 50 iterations; the certificate then reports how far it may be.
const stallBelow = 1e-10

// maxLimit is the largest limit a table may serve: the codec's ceiling.
const maxLimit = 1452

// pruneBelow drops outputs whose probability is below this from solved rows.
const pruneBelow = 1e-12

func (pr *problem) channel(s *state) Channel {
	c := Channel{Limit: pr.limit, Rows: map[int][]Atom{}}
	for r, sup := range pr.support {
		row := make([]Atom, 0, len(sup))
		var sum float64
		for k, w := range sup {
			if q := s.q[r][k]; q >= pruneBelow {
				row = append(row, Atom{w, q})
				sum += q
			}
		}
		for i := range row {
			row[i].P /= sum
		}
		c.Rows[pr.rows[r]] = row
	}
	return c
}

// SolveForPadding searches Lambda so the channel adds extra (a fraction of
// mean true bytes, 0.05 for "+5 points") above default padding, within
// tolerance 0.001, and returns the solve at that Lambda. If even Lambda = 0
// adds less, it returns the cheapest channel found that leaks at most 0.001
// bit more than the Lambda = 0 solve.
func SolveForPadding(prior Prior, limit int, extra float64, opt Options) (Result, error) {
	if math.IsNaN(extra) || extra < 0 {
		return Result{}, errors.New("solve: extra padding must be non-negative")
	}
	added := func(r Result) float64 { return r.Report.PadW - r.Report.PadD }
	lo, hi := 0.0, 1.0
	o := opt
	o.Lambda = 0
	best, err := Solve(prior, limit, o)
	if err != nil {
		return best, err
	}
	if added(best) <= extra {
		// Even the least-informative channel is affordable: among channels
		// that leak at most 0.001 bit more than it, take the one found with
		// the highest padding price, which pads least.
		floor := best.Report.IW
		warm := best.Channel
		for lambda := 1.0 / 64; lambda <= 64; lambda *= 2 {
			o.Lambda = lambda
			r, err := solveFrom(prior, limit, o, warm)
			if err != nil {
				return Result{}, err
			}
			if r.Report.IW > floor+0.001 {
				break
			}
			best, warm = r, r.Channel
		}
		return best, nil
	}
	// Grow hi until the padding falls below the target.
	warm := best.Channel
	for {
		o.Lambda = hi
		r, err := solveFrom(prior, limit, o, warm)
		if err != nil {
			return Result{}, err
		}
		warm = r.Channel
		if added(r) <= extra {
			best = r
			break
		}
		lo, hi = hi, hi*4
		if hi > 1e6 {
			return Result{}, fmt.Errorf("solve: no lambda up to 1e6 reaches %.4f added padding (last %.4f)", extra, added(r))
		}
	}
	for range 40 {
		if math.Abs(added(best)-extra) <= 0.001 {
			break
		}
		o.Lambda = (lo + hi) / 2
		r, err := solveFrom(prior, limit, o, warm)
		if err != nil {
			return Result{}, err
		}
		warm = r.Channel
		if added(r) > extra {
			lo = o.Lambda
		} else {
			hi = o.Lambda
			best = r
		}
	}
	return best, nil
}

// expClamp is exp(x) for x <= 0, with x below -700 treated as -700.
func expClamp(x float64) float64 { return detmath.Exp(max(x, -700)) }

// dualGap returns the objective minus the best of a few lower bounds.
func (pr *problem) dualGap(s *state, lambda, f float64) float64 {
	best := math.Inf(-1)
	for _, eps := range [...]float64{1e-3, 1e-6, 1e-9} {
		best = max(best, pr.lowerBound(s, lambda, eps))
	}
	return max(f-best, 0)
}
