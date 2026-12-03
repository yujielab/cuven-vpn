package tinynn

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
)

func (l *Layer) macs() int {
	if l.Sparse {
		return l.MaxActive_ * l.Out
	}
	return l.In * l.Out
}

// validateStructure checks the caps and shapes; it runs before encoding and
// at load.
func (m *Model) validateStructure() error {
	c := m.Site.Caps()
	if c.FileSize == 0 {
		return fmt.Errorf("tinynn: unknown site %d", m.Site)
	}
	if len(m.Layers) < 1 || len(m.Layers) > c.Layers {
		return fmt.Errorf("tinynn: %d layers, site %s allows %d", len(m.Layers), m.Site, c.Layers)
	}
	macs := 0
	for i := range m.Layers {
		l := &m.Layers[i]
		last := i == len(m.Layers)-1
		if l.In < 1 || l.In > MaxFanIn || l.Out < 1 || l.Out > MaxWidth {
			return fmt.Errorf("tinynn: layer %d is %dx%d", i, l.In, l.Out)
		}
		if i == 0 && l.In > c.Inputs {
			return fmt.Errorf("tinynn: %d inputs, site %s allows %d", l.In, m.Site, c.Inputs)
		}
		if i > 0 && l.In != m.Layers[i-1].Out {
			return fmt.Errorf("tinynn: layer %d takes %d inputs, layer %d gives %d", i, l.In, i-1, m.Layers[i-1].Out)
		}
		if (!last && l.Out > c.Width) || (last && l.Out > c.Outputs) {
			return fmt.Errorf("tinynn: layer %d has %d outputs", i, l.Out)
		}
		if l.Act > HardTanh || l.Shift > MaxShift {
			return fmt.Errorf("tinynn: layer %d activation %d shift %d", i, l.Act, l.Shift)
		}
		if len(l.Weights) != l.In*l.Out || len(l.Biases) != l.Out {
			return fmt.Errorf("tinynn: layer %d has %d weights, %d biases", i, len(l.Weights), len(l.Biases))
		}
		if l.Sparse {
			if i != 0 || !c.Sparse {
				return fmt.Errorf("tinynn: layer %d may not be sparse at site %s", i, m.Site)
			}
			if l.MaxActive_ < 1 || l.MaxActive_ > MaxActive {
				return fmt.Errorf("tinynn: %d active rows", l.MaxActive_)
			}
		} else if l.MaxActive_ != 0 {
			return errors.New("tinynn: active-row count on a dense layer")
		}
		if l.SignMask != nil {
			if i != 0 || len(l.SignMask) != l.In {
				return errors.New("tinynn: a sign mask belongs to the first layer, one entry per input")
			}
			for _, s := range l.SignMask {
				if s < -1 || s > 1 {
					return fmt.Errorf("tinynn: sign %d", s)
				}
			}
		}
		if l.Monotone != nil && (!last || len(l.Monotone) != l.Out || m.Layers[0].SignMask == nil) {
			return errors.New("tinynn: monotone outputs belong to the last layer and need a sign mask")
		}
		macs += l.macs()
	}
	if macs > c.MACs {
		return fmt.Errorf("tinynn: %d multiply-adds, site %s allows %d", macs, m.Site, c.MACs)
	}
	in, out := m.Inputs(), m.Outputs()
	sparse := m.Layers[0].Sparse
	if sparse {
		if m.Box.Lo != nil || m.Box.Hi != nil {
			return errors.New("tinynn: an input box on a sparse model")
		}
	} else {
		if len(m.Box.Lo) != in || len(m.Box.Hi) != in {
			return errors.New("tinynn: input box size")
		}
		for i := range in {
			if m.Box.Lo[i] > m.Box.Hi[i] {
				return fmt.Errorf("tinynn: input %d box [%d, %d]", i, m.Box.Lo[i], m.Box.Hi[i])
			}
		}
	}
	if len(m.OutLo) != out || len(m.OutHi) != out {
		return errors.New("tinynn: output bounds size")
	}
	for i := range out {
		if m.OutLo[i] > m.OutHi[i] {
			return fmt.Errorf("tinynn: output %d bounds [%d, %d]", i, m.OutLo[i], m.OutHi[i])
		}
	}
	if len(m.Tests) < MinSelfTests || len(m.Tests) > MaxSelfTests {
		return fmt.Errorf("tinynn: %d self-tests, need %d to %d", len(m.Tests), MinSelfTests, MaxSelfTests)
	}
	for k, t := range m.Tests {
		if len(t.Want) != out {
			return fmt.Errorf("tinynn: self-test %d has %d outputs", k, len(t.Want))
		}
		if sparse {
			if t.Dense != nil || len(t.Active) > m.Layers[0].MaxActive_ || !validActive(t.Active, in) {
				return fmt.Errorf("tinynn: self-test %d active rows", k)
			}
		} else {
			if t.Active != nil || len(t.Dense) != in {
				return fmt.Errorf("tinynn: self-test %d input size", k)
			}
			for i, v := range t.Dense {
				if v < m.Box.Lo[i] || v > m.Box.Hi[i] {
					return fmt.Errorf("tinynn: self-test %d input %d outside the box", k, i)
				}
			}
		}
	}
	if c.Monotone {
		masked, mono := false, false
		for _, v := range m.Layers[0].SignMask {
			masked = masked || v != 0
		}
		for _, v := range m.Layers[len(m.Layers)-1].Monotone {
			mono = mono || v
		}
		if !masked || !mono {
			return fmt.Errorf("tinynn: site %s requires a sign mask and a monotone output", m.Site)
		}
	}
	if len(m.Meta) > MaxMeta {
		return fmt.Errorf("tinynn: %d bytes of metadata", len(m.Meta))
	}
	return nil
}

// validActive reports whether rows are strictly increasing and below in.
func validActive(rows []uint16, in int) bool {
	for i, r := range rows {
		if int(r) >= in || (i > 0 && rows[i-1] >= r) {
			return false
		}
	}
	return true
}

// Load decodes a CVNN1 file for site and runs every load-time check: the
// canonical encoding, caps, sign masks and monotonicity, the interval bound
// proof and the self-tests. It returns the model only if all pass.
func Load(data []byte, site Site) (*Model, error) {
	if c := site.Caps(); c.FileSize == 0 || len(data) > c.FileSize {
		return nil, fmt.Errorf("tinynn: %d bytes, site %s allows %d", len(data), site, c.FileSize)
	}
	if len(data) > 5 && Site(data[5]) != site {
		return nil, fmt.Errorf("tinynn: file is for site %s, not %s", Site(data[5]), site)
	}
	m, err := decode(data)
	if err != nil {
		return nil, err
	}
	if m.Site != site {
		return nil, fmt.Errorf("tinynn: file is for site %s, not %s", m.Site, site)
	}
	again, err := m.Encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, data) {
		return nil, errors.New("tinynn: not the canonical encoding")
	}
	if err := m.Check(); err != nil {
		return nil, err
	}
	return m, nil
}

// Check runs the proofs and self-tests on a structurally valid model; Load
// calls it, and trainers call it before writing a file.
func (m *Model) Check() error {
	if err := m.validateStructure(); err != nil {
		return err
	}
	if err := m.checkSigns(); err != nil {
		return err
	}
	lo, hi := m.Bounds()
	for i := range lo {
		if lo[i] < int64(m.OutLo[i]) || hi[i] > int64(m.OutHi[i]) {
			return fmt.Errorf("tinynn: output %d proven in [%d, %d], declared [%d, %d]", i, lo[i], hi[i], m.OutLo[i], m.OutHi[i])
		}
	}
	sc := m.NewScratch()
	out := make([]int32, m.Outputs())
	for k, t := range m.Tests {
		var ok bool
		if t.Active != nil || m.Layers[0].Sparse {
			ok = m.InferSparse(sc, t.Active, out)
		} else {
			ok = m.InferDense(sc, t.Dense, out)
		}
		if !ok || !slices.Equal(out, t.Want) {
			return fmt.Errorf("tinynn: self-test %d gives %v, want %v", k, out, t.Want)
		}
	}
	return nil
}

// sign bits of a derivative: may be positive, may be negative.
const (
	signPos uint8 = 1
	signNeg uint8 = 2
)

func signOf(w int64) uint8 {
	switch {
	case w > 0:
		return signPos
	case w < 0:
		return signNeg
	}
	return 0
}

func flip(s uint8) uint8 { return (s&signPos)<<1 | (s&signNeg)>>1 }

// checkSigns verifies the first layer's sign mask (every weight of a masked
// input carries the input's sign) and, for each output declared monotone,
// that it is non-decreasing in sign*input for every masked input, by
// propagating derivative signs through the layers (every activation,
// rounding and saturation step is monotone non-decreasing).
func (m *Model) checkSigns() error {
	first := &m.Layers[0]
	if first.SignMask == nil {
		return nil
	}
	for i, s := range first.SignMask {
		if s == 0 {
			continue
		}
		for o := range first.Out {
			if w := int64(first.Weights[o*first.In+i]) * int64(s); w < 0 {
				return fmt.Errorf("tinynn: input %d is masked %+d but weight to unit %d is %d", i, s, o, first.Weights[o*first.In+i])
			}
		}
	}
	last := &m.Layers[len(m.Layers)-1]
	if last.Monotone == nil {
		return nil
	}
	// effect[h][o]: the possible signs of output o's change when first-layer
	// unit h increases, propagated once per unit; a masked input moved in its
	// sign direction only increases the units it has a non-zero weight to.
	effect := make([][]uint8, first.Out)
	cur := make([]uint8, MaxWidth)
	next := make([]uint8, MaxWidth)
	for h := range first.Out {
		clear(cur[:first.Out])
		cur[h] = signPos
		for _, l := range m.Layers[1:] {
			for o := range l.Out {
				var acc uint8
				for j := range l.In {
					switch signOf(int64(l.Weights[o*l.In+j])) {
					case signPos:
						acc |= cur[j]
					case signNeg:
						acc |= flip(cur[j])
					}
				}
				next[o] = acc
			}
			cur, next = next, cur
		}
		effect[h] = append([]uint8(nil), cur[:last.Out]...)
	}
	for i, s := range first.SignMask {
		if s == 0 {
			continue
		}
		for h := range first.Out {
			if first.Weights[h*first.In+i] == 0 {
				continue
			}
			for o, mono := range last.Monotone {
				if mono && effect[h][o]&signNeg != 0 {
					return fmt.Errorf("tinynn: output %d is declared monotone but may decrease in input %d", o, i)
				}
			}
		}
	}
	return nil
}

// roundShift divides by 2^s rounding half up (floor(x/2^s + 1/2)).
func roundShift(x int64, s uint8) int64 {
	if s == 0 {
		return x
	}
	return (x + 1<<(s-1)) >> s
}

func activate(x int64, a Activation) int64 {
	switch a {
	case ReLU:
		return max(x, 0)
	case HardTanh:
		return min(max(x, -One), One)
	}
	return x
}

func saturate16(x int64) int64 { return min(max(x, math.MinInt16), math.MaxInt16) }
func saturate32(x int64) int64 { return min(max(x, math.MinInt32), math.MaxInt32) }

// finish turns an accumulator into a layer output.
func finish(acc int64, l *Layer, last bool) int64 {
	y := activate(roundShift(acc, l.Shift), l.Act)
	if last {
		return saturate32(y)
	}
	return saturate16(y)
}

// Bounds returns intervals that provably contain every output over the
// declared input box (dense) or over every set of at most MaxActive_ active
// rows (sparse): interval bound propagation, exact for each layer's affine
// map and monotone steps.
func (m *Model) Bounds() (lo, hi []int64) {
	first := &m.Layers[0]
	lo, hi = make([]int64, first.Out), make([]int64, first.Out)
	last0 := len(m.Layers) == 1
	if first.Sparse {
		row := make([]int64, first.In)
		for o := range first.Out {
			for i := range first.In {
				row[i] = int64(first.Weights[o*first.In+i])
			}
			k := min(first.MaxActive_, len(row))
			l, h := int64(first.Biases[o]), int64(first.Biases[o])
			selectSmallest(row, k) // row[:k] are the k smallest
			for _, v := range row[:k] {
				if v < 0 {
					l += v * One
				}
			}
			selectSmallest(row, len(row)-k) // row[len-k:] are the k largest
			for _, v := range row[len(row)-k:] {
				if v > 0 {
					h += v * One
				}
			}
			lo[o], hi[o] = finish(l, first, last0), finish(h, first, last0)
		}
	} else {
		lo, hi = affineBounds(first, toInt64(m.Box.Lo), toInt64(m.Box.Hi), last0)
	}
	for i := 1; i < len(m.Layers); i++ {
		lo, hi = affineBounds(&m.Layers[i], lo, hi, i == len(m.Layers)-1)
	}
	return lo, hi
}

// selectSmallest reorders v so that v[:k] hold its k smallest values
// (Hoare quickselect, expected linear time; deterministic pivots).
func selectSmallest(v []int64, k int) {
	lo, hi := 0, len(v)-1
	for lo < hi && k > lo && k <= hi {
		p := v[lo+(hi-lo)/2]
		i, j := lo, hi
		for i <= j {
			for v[i] < p {
				i++
			}
			for v[j] > p {
				j--
			}
			if i <= j {
				v[i], v[j] = v[j], v[i]
				i++
				j--
			}
		}
		switch {
		case k <= j:
			hi = j
		case k >= i:
			lo = i
		default:
			return
		}
	}
}

func toInt64(v []int16) []int64 {
	out := make([]int64, len(v))
	for i, x := range v {
		out[i] = int64(x)
	}
	return out
}

func affineBounds(l *Layer, xlo, xhi []int64, last bool) (lo, hi []int64) {
	lo, hi = make([]int64, l.Out), make([]int64, l.Out)
	for o := range l.Out {
		a, b := int64(l.Biases[o]), int64(l.Biases[o])
		for i := range l.In {
			w := int64(l.Weights[o*l.In+i])
			if w >= 0 {
				a += w * xlo[i]
				b += w * xhi[i]
			} else {
				a += w * xhi[i]
				b += w * xlo[i]
			}
		}
		lo[o], hi[o] = finish(a, l, last), finish(b, l, last)
	}
	return lo, hi
}

// Scratch holds a model's working buffers so inference does not allocate.
type Scratch struct{ a, b []int64 }

// NewScratch returns buffers for m.
func (m *Model) NewScratch() *Scratch {
	w := 0
	for _, l := range m.Layers {
		w = max(w, l.Out, l.In)
	}
	return &Scratch{a: make([]int64, w), b: make([]int64, w)}
}

// fits reports whether sc is large enough for m.
func (m *Model) fits(sc *Scratch) bool {
	if sc == nil {
		return false
	}
	for _, l := range m.Layers {
		if len(sc.a) < max(l.In, l.Out) || len(sc.b) < max(l.In, l.Out) {
			return false
		}
	}
	return true
}

// InferDense evaluates a dense-input model on x (Q8) into out. Each input is
// clamped to the declared box first, so the proven output bounds hold for any
// x (clamping is monotone, so monotonicity holds too). It reports false,
// leaving out unspecified, when the shapes or the scratch do not match.
func (m *Model) InferDense(sc *Scratch, x []int16, out []int32) bool {
	if m.Layers[0].Sparse || len(x) != m.Inputs() || len(out) != m.Outputs() || !m.fits(sc) {
		return false
	}
	cur := sc.a[:len(x)]
	for i, v := range x {
		cur[i] = int64(min(max(v, m.Box.Lo[i]), m.Box.Hi[i]))
	}
	m.forward(sc, cur, 0, out)
	return true
}

// InferSparse evaluates a sparse-input model on its active rows (strictly
// increasing, at most MaxActive_ of them) into out.
func (m *Model) InferSparse(sc *Scratch, active []uint16, out []int32) bool {
	first := &m.Layers[0]
	if !first.Sparse || len(active) > first.MaxActive_ || len(out) != m.Outputs() || !validActive(active, first.In) || !m.fits(sc) {
		return false
	}
	h := sc.a[:first.Out]
	last := len(m.Layers) == 1
	for o := range first.Out {
		acc := int64(first.Biases[o])
		row := first.Weights[o*first.In : (o+1)*first.In]
		for _, r := range active {
			acc += int64(row[r]) * One
		}
		h[o] = finish(acc, first, last)
	}
	m.forward(sc, h, 1, out)
	return true
}

// forward runs layers from..end on cur, which aliases sc.a.
func (m *Model) forward(sc *Scratch, cur []int64, from int, out []int32) {
	nxt := sc.b
	for li := from; li < len(m.Layers); li++ {
		l := &m.Layers[li]
		last := li == len(m.Layers)-1
		y := nxt[:l.Out]
		for o := range l.Out {
			acc := int64(l.Biases[o])
			row := l.Weights[o*l.In : (o+1)*l.In]
			for i, w := range row {
				acc += int64(w) * cur[i]
			}
			y[o] = finish(acc, l, last)
		}
		cur, nxt = y, cur[:cap(cur)]
	}
	for i := range out {
		out[i] = int32(cur[i])
	}
}

// expQ16[k] is round(2^16 * exp(-k/64)) for k in [0, 1024], computed by
// repeated fixed-point multiplication so every platform gets the same table.
var expQ16 = func() [1025]uint32 {
	const r = 4228380000 // round(2^32 * exp(-1/64))
	var t [1025]uint32
	x := uint64(1) << 48 // 1.0 in Q48
	for k := range t {
		t[k] = uint32((x + 1<<31) >> 32)
		hi, lo := bits.Mul64(x, r)
		x = hi<<32 | lo>>32
	}
	return t
}()

// SampleLogits draws an index with probability proportional to
// exp(logit) for logits in Q8 nats, using one uniform 64-bit word u. The gap
// to the largest logit is floored to a multiple of 1/64 nat (a relative
// weight error below 1.6 %), and weights round to 1/65536 of the largest, so
// logits about 11.8 nats or more below it get weight 0. The draw is exact for
// the quantised weights up to a bias below n/2^32.
func SampleLogits(logits []int32, u uint64) int {
	if len(logits) == 0 {
		return -1
	}
	top := slices.Max(logits)
	var total uint64
	for _, l := range logits {
		total += uint64(expQ16[min((int64(top)-int64(l))>>2, 1024)])
	}
	x := ((u >> 32) * total) >> 32
	for i, l := range logits {
		w := uint64(expQ16[min((int64(top)-int64(l))>>2, 1024)])
		if x < w {
			return i
		}
		x -= w
	}
	return len(logits) - 1
}
