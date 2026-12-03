package channel

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	mathrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// BudgetDepth is the most padding above the draws a direction may have
// earned and not yet spent, in bytes.
const BudgetDepth = 32 << 10

// alias is one row compiled for O(1) sampling (Vose's method in integers):
// pick a column uniformly, keep it with probability prob/WeightTotal, else
// take its alias. The sampled distribution is exactly Weights/WeightTotal up
// to the column draw's bias, below n/2^32.
type alias struct {
	sizes []uint16
	prob  []uint32 // in [0, WeightTotal]
	other []uint16
}

func compile(r Row) alias {
	n := len(r.Sizes)
	a := alias{sizes: make([]uint16, n), prob: make([]uint32, n), other: make([]uint16, n)}
	scaled := make([]uint64, n)
	var small, large []int
	for i, w := range r.Weights {
		a.sizes[i] = uint16(r.Sizes[i])
		scaled[i] = uint64(w) * uint64(n)
		if scaled[i] < WeightTotal {
			small = append(small, i)
		} else {
			large = append(large, i)
		}
	}
	for len(small) > 0 && len(large) > 0 {
		l := small[len(small)-1]
		small = small[:len(small)-1]
		g := large[len(large)-1]
		a.prob[l], a.other[l] = uint32(scaled[l]), uint16(g)
		scaled[g] -= WeightTotal - scaled[l]
		if scaled[g] < WeightTotal {
			large = large[:len(large)-1]
			small = append(small, g)
		}
	}
	for _, i := range append(small, large...) {
		a.prob[i], a.other[i] = WeightTotal, uint16(i)
	}
	return a
}

func (a *alias) sample(x uint64) int {
	col := int(((x >> 32) * uint64(len(a.sizes))) >> 32)
	if uint32(x&0xffff) < a.prob[col] {
		return int(a.sizes[col])
	}
	return int(a.sizes[a.other[col]])
}

type compiled struct {
	limit int
	unit  Unit
	draws []int // ascending, parallel to rows
	rows  []alias
}

// Tables are compiled channel tables, shared by every session that uses them
// (a client's tunnel, or each granted session of a relay), with the random
// stream they all draw from. They are immutable apart from the stream, which
// a mutex guards.
type Tables struct {
	tables []compiled // envelope unit, ascending limit
	betaBP int
	digest [32]byte

	mu  sync.Mutex
	rng *mathrand.ChaCha8
}

// Compile validates and compiles f, seeding the stream from crypto/rand.
func Compile(f *File) (*Tables, error) {
	if f == nil {
		return nil, errors.New("channel: no file")
	}
	enc, err := f.Encode()
	if err != nil {
		return nil, err
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	t := compileSeeded(f, seed)
	t.digest = Digest(enc)
	clear(seed[:])
	return t, nil
}

func compileSeeded(f *File, seed [32]byte) *Tables {
	t := &Tables{betaBP: f.BetaBP, rng: mathrand.NewChaCha8(seed)}
	for _, tb := range f.Tables {
		if tb.Unit != UnitEnvelope {
			continue
		}
		c := compiled{limit: tb.Limit, unit: tb.Unit}
		for _, r := range tb.Rows {
			c.draws = append(c.draws, r.Draw)
			c.rows = append(c.rows, compile(r))
		}
		t.tables = append(t.tables, c)
	}
	return t
}

// Policy is the U1 size channel as a cuventransport.SizePolicy: one session's
// budget over shared Tables (about 64 bytes of its own). It is safe for
// concurrent use; one policy should serve one tunnel or one relay session,
// since its budget is shared by its callers.
type Policy struct {
	t *Tables

	lowData   atomic.Bool
	floor     atomic.Bool
	expensive atomic.Bool

	credit [2]int64 // per direction, in byte-basis-points (bytes * 10,000); guarded by t.mu

	draws, lengthened, budgetEmpty atomic.Uint64
}

var _ cuventransport.SizePolicy = (*Policy)(nil)

// New compiles f into tables of its own and returns a session over them.
func New(f *File) (*Policy, error) {
	t, err := Compile(f)
	if err != nil {
		return nil, err
	}
	return t.NewSession(), nil
}

// NewSession returns a policy over t whose budget starts full in each
// direction.
func (t *Tables) NewSession() *Policy {
	p := &Policy{t: t}
	p.credit[0] = BudgetDepth * 10000
	p.credit[1] = BudgetDepth * 10000
	return p
}

func newPolicy(f *File, seed [32]byte) *Policy { return compileSeeded(f, seed).NewSession() }

// SetLowDataMode makes every later choice the identity (exactly default
// padding) while on.
func (p *Policy) SetLowDataMode(on bool) { p.lowData.Store(on) }

// SetExpensivePath halves the budget rate while on.
func (p *Policy) SetExpensivePath(on bool) { p.expensive.Store(on) }

// TargetSize implements cuventransport.SizePolicy: the default draw, then
// Choose. kind is not read: cover is sized like data, and the channel never
// learns an envelope's kind. The draw's random word comes from the policy's
// ChaCha8 stream (seeded from crypto/rand), not from crypto/rand per call.
func (p *Policy) TargetSize(direction cuventransport.Direction, _ cuventransport.Kind, minWire, maxWire int) int {
	_, w := p.DrawAndChoose(direction, minWire, maxWire)
	return w
}

// DrawAndChoose is TargetSize returning the default draw as well, for the
// length-privacy meter (core/shaping/meter), which the caller feeds.
func (p *Policy) DrawAndChoose(direction cuventransport.Direction, minWire, maxWire int) (draw, wire int) {
	maxWire = min(maxWire, cuventransport.MaxDatagramSize)
	// No early return when the envelope fills the limit: BucketSize then
	// draws minWire, and choose still earns budget on it, so the budget
	// stays a function of the draws and outputs alone (P1).
	p.t.mu.Lock()
	defer p.t.mu.Unlock()
	d := cuventransport.BucketSize(p.t.rng.Uint64(), minWire, maxWire)
	return d, p.choose(direction, p.floored(d, maxWire), maxWire)
}

// SetFloor turns on the W1 floor map (ROADMAP16 W1, shaping.BucketFloor):
// a draw that is not a bucket value (the default policy's 0-32 random bytes
// when no bucket fits under the limit) becomes maxWire before Choose, so no
// envelope with room is sent below its bucket floor or unpadded. The map is a
// deterministic function of the draw and the public limit, so the channel's
// guarantee still holds; it costs padding only while a limit below the next
// bucket is in force. Low Data Mode still sends the plain default draw.
func (p *Policy) SetFloor(on bool) { p.floor.Store(on) }

// floored applies FloorDraw when the floor is on. It reads only the draw and
// the limit (a full envelope's draw is minWire >= maxWire and stays), so the
// value passed to choose is a function of (draw, limit) alone.
func (p *Policy) floored(d, maxWire int) int {
	if !p.floor.Load() || p.lowData.Load() {
		return d
	}
	return FloorDraw(d, maxWire)
}

// isBucketValue[s] is true for the default policy's bucket values.
var isBucketValue = func() (t [cuventransport.MaxDatagramSize + 1]bool) {
	for _, b := range cuventransport.WireBuckets() {
		t[b] = true
	}
	return t
}()

// FloorDraw is the W1 floor map on one default draw d under limit maxWire: a
// bucket value, or a draw at or above maxWire, stays; anything else (the
// default's 0-32 random bytes where no bucket fits) becomes maxWire. It is a
// pure function of the draw and the public limit, so a channel applied after
// it keeps its guarantee. Module evaluation applies it as Policy does.
func FloorDraw(d, maxWire int) int {
	if d >= maxWire || (d >= 0 && d < len(isBucketValue) && isBucketValue[d]) {
		return d
	}
	return maxWire
}

// Choose post-processes one default draw d under limit maxWire. It reads d,
// the limit (a path property), the direction's budget (a function of earlier
// draws and outputs) and the Low Data Mode and expensive-path switches; never
// a true length, a kind or a time. It returns d when d is not a bucket value
// with a row, d is above every grid limit at or below maxWire, the budget
// cannot pay, Low Data Mode is on, or the direction is invalid.
func (p *Policy) Choose(direction cuventransport.Direction, d, maxWire int) int {
	p.t.mu.Lock()
	defer p.t.mu.Unlock()
	return p.choose(direction, d, maxWire)
}

// choose is Choose with p.t.mu held.
func (p *Policy) choose(direction cuventransport.Direction, d, maxWire int) int {
	if direction > cuventransport.ServerToClient || p.lowData.Load() {
		return d
	}
	t := p.table(maxWire)
	if t == nil || d > t.limit {
		return d
	}
	beta := int64(p.t.betaBP)
	if p.expensive.Load() {
		beta /= 2
	}
	p.draws.Add(1)
	c := &p.credit[direction]
	*c = min(*c+int64(d)*beta, BudgetDepth*10000)
	i, ok := slices.BinarySearch(t.draws, d)
	if !ok {
		return d
	}
	w := t.rows[i].sample(p.t.rng.Uint64())
	cost := int64(w-d) * 10000
	if cost > *c {
		p.budgetEmpty.Add(1)
		return d
	}
	*c -= cost
	if w > d {
		p.lengthened.Add(1)
	}
	return w
}

// table returns the envelope table of the largest limit at or below maxWire.
func (p *Policy) table(maxWire int) *compiled {
	for i := len(p.t.tables) - 1; i >= 0; i-- {
		if p.t.tables[i].limit <= maxWire {
			return &p.t.tables[i]
		}
	}
	return nil
}

// Stats are the policy's counters.
type Stats struct {
	// Draws counts choices that reached a table; Lengthened those that
	// returned more than the draw; BudgetEmpty those the budget refused.
	Draws, Lengthened, BudgetEmpty uint64
	// Digest identifies the tables (the file's trailing SHA-256).
	Digest [32]byte
}

// Stats returns the counters.
func (p *Policy) Stats() Stats {
	return Stats{Draws: p.draws.Load(), Lengthened: p.lengthened.Load(), BudgetEmpty: p.budgetEmpty.Load(), Digest: p.t.digest}
}

// Quantize turns a solved row (sizes ascending, probabilities summing to
// about 1) into integer weights summing to WeightTotal by largest remainder;
// outputs whose weight rounds to zero are dropped.
func Quantize(draw int, sizes []int, probs []float64) (Row, error) {
	if len(sizes) != len(probs) || len(sizes) == 0 {
		return Row{}, errors.New("channel: sizes and probabilities differ")
	}
	var sum float64
	for _, q := range probs {
		if math.IsNaN(q) || q < 0 {
			return Row{}, fmt.Errorf("channel: probability %v", q)
		}
		sum += q
	}
	if sum <= 0 {
		return Row{}, errors.New("channel: empty row")
	}
	type part struct {
		i    int
		w    uint32
		frac float64
	}
	parts := make([]part, len(sizes))
	var given uint32
	for i, q := range probs {
		exact := q / sum * WeightTotal
		w := uint32(math.Floor(exact))
		parts[i] = part{i, w, exact - float64(w)}
		given += w
	}
	order := make([]int, len(parts))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		switch {
		case parts[a].frac > parts[b].frac:
			return -1
		case parts[a].frac < parts[b].frac:
			return 1
		}
		return a - b
	})
	for k := 0; given < WeightTotal; k++ {
		parts[order[k%len(order)]].w++
		given++
	}
	row := Row{Draw: draw}
	for _, pt := range parts {
		if pt.w > 0 {
			row.Sizes = append(row.Sizes, sizes[pt.i])
			row.Weights = append(row.Weights, pt.w)
		}
	}
	return row, nil
}
