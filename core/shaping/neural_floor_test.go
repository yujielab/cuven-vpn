package shaping

import (
	"math"
	"math/rand/v2"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/detmath"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/feature"
)

// Tests of the interim floor (ROADMAP16 W1): Neural asks the network at the
// default policy's bucket draw, never goes below it, and reads nothing but the
// draw, the direction, the datagram limit and its own earlier sizes.

const maxDatagram = cuventransport.MaxDatagramSize

// floorLimits are datagram limits the floor is checked at: the five limits of
// DESIGN12's oracle, a bucket edge and limits without a bucket near the top.
var floorLimits = []int{maxDatagram, 1400, 1360, 1350, 1300, 1280, 1232}

func isBucket(size int) bool { return slices.Contains(wireBuckets[:], size) }

// hasBucket reports whether a default-policy bucket lies in [minWire, maxWire].
func hasBucket(minWire, maxWire int) bool {
	for _, b := range wireBuckets {
		if b >= minWire && b <= maxWire {
			return true
		}
	}
	return false
}

func TestBucketFloor(t *testing.T) {
	for _, test := range []struct{ minWire, maxWire, floor, step int }{
		{1, maxDatagram, 96, 128},
		{96, maxDatagram, 96, 128},
		{97, maxDatagram, 128, 192},
		{1024, maxDatagram, 1024, 1232},
		{1233, maxDatagram, 1360, 1452},
		{1361, maxDatagram, 1452, 1452},
		{1200, 1300, 1232, 1232}, // The next bucket does not fit.
		{1233, 1359, 1359, 1359}, // No bucket: pad to the limit, not by 0 to 32 random bytes.
		{1300, 1360, 1360, 1360}, // The limit is a bucket.
		{50, 90, 90, 90},         // Below the smallest bucket.
		{100, 100, 100, 100},     // No room.
		{100, 50, 100, 100},      // No room.
		{1451, maxDatagram, 1452, 1452},
	} {
		if got := BucketFloor(test.minWire, test.maxWire); got != test.floor {
			t.Errorf("BucketFloor(%d, %d) = %d, want %d", test.minWire, test.maxWire, got, test.floor)
		}
		for _, random := range []uint64{1, 2, 3, 5, 0xfffffffffffffffd} {
			if got := bucketDraw(random, test.minWire, test.maxWire); got != test.floor {
				t.Errorf("bucketDraw(%#x, %d, %d) = %d, want %d", random, test.minWire, test.maxWire, got, test.floor)
			}
		}
		for _, random := range []uint64{0, 4, 0xfffffffffffffffc} {
			if got := bucketDraw(random, test.minWire, test.maxWire); got != test.step {
				t.Errorf("bucketDraw(%#x, %d, %d) = %d, want %d", random, test.minWire, test.maxWire, got, test.step)
			}
		}
	}
}

// TestBucketsMatchDefaultPolicy keeps wireBuckets equal to the default
// policy's private list: wherever a bucket fits, the default policy chooses
// exactly the floor or the step draw, and both occur; where none fits, it adds
// random bytes and the floor pads to the limit.
func TestBucketsMatchDefaultPolicy(t *testing.T) {
	policy := cuventransport.DefaultSizePolicy()
	samples := 24
	if testing.Short() {
		samples = 6
	}
	for _, maxWire := range append(slices.Clone(floorLimits), 1000, 200, 100, 90) {
		seen := map[int]map[int]bool{} // floor → sizes the default policy chose
		for minWire := 1; minWire < maxWire; minWire++ {
			floor, step := BucketFloor(minWire, maxWire), bucketDraw(0, minWire, maxWire)
			for range samples {
				size := policy.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, maxWire)
				if !hasBucket(minWire, maxWire) {
					if isBucket(size) || size < minWire || size > min(minWire+32, maxWire) || floor != maxWire {
						t.Fatalf("[%d, %d] without a bucket: default %d, floor %d", minWire, maxWire, size, floor)
					}
					continue
				}
				if size != floor && size != step {
					t.Fatalf("[%d, %d]: default policy chose %d, floor %d, step %d", minWire, maxWire, size, floor, step)
				}
				if seen[floor] == nil {
					seen[floor] = map[int]bool{}
				}
				seen[floor][size] = true
			}
		}
		for floor, sizes := range seen {
			step := bucketDraw(0, floor, maxWire)
			if !sizes[floor] || !sizes[step] {
				t.Errorf("limit %d, floor %d: default policy chose %v, want %d and %d", maxWire, floor, sizes, floor, step)
			}
		}
	}
}

// floorDraws is the number of sizes TestFloorProperty draws: 10^7 (the W1
// gate), 10^6 under the race detector, which makes each draw about ten times
// slower, and 10^5 with -short.
func floorDraws() int {
	switch {
	case testing.Short():
		return 100_000
	case raceEnabled:
		return 1_000_000
	}
	return 10_000_000
}

// TestFloorProperty draws sizes from live Neural policies with the shipped
// model over random envelopes (both directions, every kind, random limits
// including ones above the datagram size and ones without room) and requires
// every size to lie in [BucketFloor, limit]: no envelope is ever sent below
// its floor, so none with room is sent unpadded unless its length already is
// a bucket.
func TestFloorProperty(t *testing.T) {
	t.Cleanup(func() { _ = UseModel(nil) })
	_ = UseModel(nil)
	draws := floorDraws()
	workers := runtime.GOMAXPROCS(0)
	type tally struct {
		draws, room, atFloor, atBucket, atLimit, noRoom int
		pad, base                                       int64
	}
	var (
		mu    sync.Mutex
		total tally
		wg    sync.WaitGroup
	)
	for w := range workers {
		n := draws / workers
		if w == 0 {
			n += draws % workers
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			policy, err := NewNeural()
			if err != nil {
				t.Error(err)
				return
			}
			r := rand.New(rand.NewPCG(uint64(w), 0xf1004))
			var local tally
			for range n {
				direction := cuventransport.Direction(r.IntN(2))
				kind := cuventransport.Kind(1 + r.IntN(3))
				maxWire := maxDatagram
				switch r.IntN(8) {
				case 0:
					maxWire = 1 + r.IntN(maxDatagram)
				case 1:
					maxWire = 1232 + r.IntN(maxDatagram-1232+1)
				case 2:
					maxWire = maxDatagram + 1 + r.IntN(4096)
				}
				limit := min(maxWire, maxDatagram)
				minWire := 1 + r.IntN(limit)
				if r.IntN(32) == 0 {
					maxWire = minWire - r.IntN(minWire) // No room.
				}
				size := policy.TargetSize(direction, kind, minWire, maxWire)
				local.draws++
				if maxWire <= minWire || minWire >= maxDatagram {
					if size != minWire {
						t.Errorf("no room in [%d, %d]: size %d", minWire, maxWire, size)
						return
					}
					local.noRoom++
					continue
				}
				floor := BucketFloor(minWire, limit)
				if size < floor || size > limit || size < minWire {
					t.Errorf("[%d, %d] %v %v: size %d outside [floor %d, %d]", minWire, maxWire, direction, kind, size, floor, limit)
					return
				}
				local.room++
				local.pad += int64(size - minWire)
				local.base += int64(minWire)
				switch {
				case size == floor:
					local.atFloor++
				case size == limit:
					local.atLimit++
				}
				if isBucket(size) {
					local.atBucket++
				}
			}
			if f := policy.Fallbacks(); f != 0 {
				t.Errorf("%d calls fell back to the bucket draw", f)
			}
			mu.Lock()
			total.draws += local.draws
			total.room += local.room
			total.atFloor += local.atFloor
			total.atBucket += local.atBucket
			total.atLimit += local.atLimit
			total.noRoom += local.noRoom
			total.pad += local.pad
			total.base += local.base
			mu.Unlock()
		}()
	}
	wg.Wait()
	if total.draws != draws {
		t.Fatalf("drew %d sizes, want %d", total.draws, draws)
	}
	t.Logf("%d draws: %d with room, none below the floor; %.1f%% exactly at the floor, %.1f%% at the limit, "+
		"%.1f%% on a bucket value; padding %.1f%% of unpadded bytes (uniform lengths); %d without room left unchanged",
		total.draws, total.room, 100*float64(total.atFloor)/float64(total.room), 100*float64(total.atLimit)/float64(total.room),
		100*float64(total.atBucket)/float64(total.room), 100*float64(total.pad)/float64(total.base), total.noRoom)
}

// floorEnvelope is one envelope of a replayed sequence.
type floorEnvelope struct {
	direction        cuventransport.Direction
	minWire, maxWire int
}

// replayFloored sizes a sequence with a fresh simulator state on net.
func replayFloored(net *network, seed [32]byte, seq []floorEnvelope) []int {
	s := &Simulator{net: net, rng: newChaCha(seed), scratch: net.newScratch()}
	out := make([]int, len(seq))
	for i, e := range seq {
		out[i], _ = s.FlooredSize(e.direction, e.minWire, e.maxWire)
	}
	return out
}

// floorWarmUp fills both directions' histories before the envelope under test.
var floorWarmUp = []floorEnvelope{
	{0, 140, maxDatagram}, {1, 1359, maxDatagram}, {0, 79, maxDatagram}, {1, 700, 1300},
	{0, 1359, 1400}, {1, 300, maxDatagram}, {0, 1000, maxDatagram}, {1, 1359, maxDatagram},
}

// TestFloorIsolation is the structural half of the leak bound, exhaustive
// over lengths: for every limit, direction and length with room, the sizes
// chosen for a warmed-up state equal those chosen for any other length with
// the same BucketFloor, the same seed and the same state. So the sizes
// depend on a length only through its floor (and the step draw, which depends
// on the floor alone).
func TestFloorIsolation(t *testing.T) {
	shipped, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	models := map[string]*Model{"shipped": shipped, "random": testModel(t, 11, 16, 8)}
	if raceEnabled || testing.Short() {
		delete(models, "random") // Still exhaustive for the shipped model.
	}
	for name, m := range models {
		net, err := newNetwork(m)
		if err != nil {
			t.Fatal(err)
		}
		for li, maxWire := range floorLimits {
			for direction := range cuventransport.Direction(2) {
				seed := [32]byte{byte(li), byte(direction), 0xf1}
				reference := map[int][]int{}
				seq := slices.Clone(floorWarmUp)
				for minWire := 1; minWire < maxWire; minWire++ {
					// Three envelopes of this length, so the floor's own
					// history is part of what must not differ.
					seq = append(seq[:len(floorWarmUp)],
						floorEnvelope{direction, minWire, maxWire}, floorEnvelope{direction, minWire, maxWire},
						floorEnvelope{direction, minWire, maxWire})
					got := replayFloored(net, seed, seq)
					floor := BucketFloor(minWire, maxWire)
					for _, size := range got[len(floorWarmUp):] {
						if size < floor || size > maxWire {
							t.Fatalf("%s, limit %d, length %d: size %d outside [%d, %d]", name, maxWire, minWire, size, floor, maxWire)
						}
					}
					if want, ok := reference[floor]; !ok {
						reference[floor] = got
					} else if !slices.Equal(got, want) {
						t.Fatalf("%s, limit %d, %v: length %d sized %v, another length with floor %d sized %v",
							name, maxWire, direction, minWire, got, floor, want)
					}
				}
			}
		}
	}
}

// TestFloorSequenceIsolation checks whole sequences: two random sequences
// whose lengths differ but whose floors, directions and limits agree get equal
// sizes from equal seeds.
func TestFloorSequenceIsolation(t *testing.T) {
	m, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	net, err := newNetwork(m)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(16, 1))
	// classMember returns a random length with the given floor at maxWire.
	classMember := func(floor, maxWire int) int {
		for {
			if candidate := 1 + r.IntN(maxWire-1); BucketFloor(candidate, maxWire) == floor {
				return candidate
			}
		}
	}
	sequences := 2000
	if testing.Short() || raceEnabled {
		sequences = 300
	}
	for i := range sequences {
		a := make([]floorEnvelope, 64)
		b := make([]floorEnvelope, 64)
		for j := range a {
			maxWire := floorLimits[r.IntN(len(floorLimits))]
			minWire := 1 + r.IntN(maxWire-1)
			direction := cuventransport.Direction(r.IntN(2))
			a[j] = floorEnvelope{direction, minWire, maxWire}
			b[j] = floorEnvelope{direction, classMember(BucketFloor(minWire, maxWire), maxWire), maxWire}
		}
		seed := [32]byte{byte(i), byte(i >> 8), 0x5e}
		if sa, sb := replayFloored(net, seed, a), replayFloored(net, seed, b); !slices.Equal(sa, sb) {
			t.Fatalf("sequence %d: equal floors gave sizes %v and %v", i, sa, sb)
		}
	}
}

// TestFlooredSizeReplaysNeural checks that Simulator.FlooredSize is the live
// policy: a Neural with the same seed chooses the same sizes, whatever kinds
// it is told, so neither kind nor anything else outside FlooredSize's
// arguments reaches the size.
func TestFlooredSizeReplaysNeural(t *testing.T) {
	for _, m := range []*Model{testModel(t, 12, 8), mustDefault(t)} {
		seed := [32]byte{12}
		n, err := NewNeuralFromModel(m)
		if err != nil {
			t.Fatal(err)
		}
		n.rng = newChaCha(seed)
		s, err := NewSimulator(m, seed)
		if err != nil {
			t.Fatal(err)
		}
		r := rand.New(rand.NewPCG(12, 13))
		for i := range 20000 {
			direction := cuventransport.Direction(r.IntN(2))
			maxWire := floorLimits[r.IntN(len(floorLimits))]
			minWire := 1 + r.IntN(maxWire+8)
			kind := cuventransport.Kind(1 + r.IntN(3))
			live := n.TargetSize(direction, kind, minWire, maxWire)
			replay, ok := s.FlooredSize(direction, minWire, maxWire)
			if live != replay {
				t.Fatalf("envelope %d (%v %v [%d, %d]): Neural %d, FlooredSize %d", i, direction, kind, minWire, maxWire, live, replay)
			}
			if ok != (minWire < maxWire) {
				t.Fatalf("envelope %d [%d, %d]: ok = %v", i, minWire, maxWire, ok)
			}
		}
	}
}

func mustDefault(t *testing.T) *Model {
	t.Helper()
	m, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func newChaCha(seed [32]byte) *rand.ChaCha8 { return rand.NewChaCha8(seed) }

// addNetworkDistribution adds weight times the exact distribution of the
// network's size for [minWire, maxWire] (1 <= minWire < maxWire) to p, as
// feature.Draw samples it: a bin with probability proportional to
// Exp(score - best) among the bins that intersect the range, then a uniform
// size in that intersection.
func addNetworkDistribution(p []float64, net *network, sc *scratch, history *feature.History, direction, kind uint8, minWire, maxWire, interArrival int, weight float64) {
	scores := net.logits(sc, feature.Bin(net.bins, minWire), direction, kind, history, interArrival)
	first, last, best := feature.Bin(net.bins, minWire), -1, math.Inf(-1)
	for i := first; i < len(net.bins); i++ {
		if _, _, fits := feature.Feasible(net.bins, i, minWire, maxWire); !fits {
			break
		}
		best, last = max(best, scores[i]), i
	}
	total := 0.0
	for i := first; i <= last; i++ {
		total += detmath.Exp(scores[i] - best)
	}
	for i := first; i <= last; i++ {
		lo, hi, _ := feature.Feasible(net.bins, i, minWire, maxWire)
		share := weight * detmath.Exp(scores[i]-best) / total / float64(hi-lo+1)
		for size := lo; size <= hi; size++ {
			p[size] += share
		}
	}
}

// flooredDistribution returns the exact distribution of the floor's size
// over [0, maxWire] for an envelope of minWire bytes in a given state.
func flooredDistribution(net *network, sc *scratch, history *feature.History, direction uint8, minWire, maxWire int) []float64 {
	type draw struct {
		size   int
		weight float64
	}
	p := make([]float64, maxWire+1)
	floor, step := BucketFloor(minWire, maxWire), bucketDraw(0, minWire, maxWire)
	draws := []draw{{floor, 1}}
	if step != floor {
		draws = []draw{{floor, 0.75}, {step, 0.25}} // random&3 == 0 with probability 1/4
	}
	for _, d := range draws {
		if d.size >= maxWire {
			p[maxWire] += d.weight
			continue
		}
		addNetworkDistribution(p, net, sc, history, direction, uint8(cuventransport.Data), d.size, maxWire, floorArrival, d.weight)
	}
	return p
}

// defaultDistribution returns the exact distribution of
// cuventransport.DefaultSizePolicy over [0, maxWire].
func defaultDistribution(minWire, maxWire int) []float64 {
	p := make([]float64, maxWire+1)
	if !hasBucket(minWire, maxWire) {
		spread := min(32, maxWire-minWire) + 1
		for size := minWire; size < minWire+spread; size++ {
			p[size] += 1 / float64(spread)
		}
		return p
	}
	floor, step := BucketFloor(minWire, maxWire), bucketDraw(0, minWire, maxWire)
	p[floor] += 0.75
	p[step] += 0.25
	return p
}

// TestFloorExactDistributionMatchesPolicy ties the exact computation below to
// the code: the bin histogram of the policy's sizes from one state is within
// sampling error of flooredDistribution.
func TestFloorExactDistributionMatchesPolicy(t *testing.T) {
	m, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	net, err := newNetwork(m)
	if err != nil {
		t.Fatal(err)
	}
	sc := net.newScratch()
	history := feature.History{9, 23, 2, 17}
	samples := 50000
	if testing.Short() || raceEnabled {
		samples = 20000
	}
	rng := newChaCha([32]byte{0xd1})
	for _, c := range []struct {
		history          feature.History
		direction        uint8
		minWire, maxWire int
	}{
		{feature.History{}, 0, 140, maxDatagram},
		{history, 0, 700, maxDatagram},
		{feature.History{}, 1, 1233, maxDatagram},
		{history, 1, 60, 1300},
		{feature.History{}, 0, 1100, 1350},
		{history, 1, 129, 1400},
	} {
		exact := flooredDistribution(net, &sc, &c.history, c.direction, c.minWire, c.maxWire)
		want := make([]float64, len(net.bins))
		for size, p := range exact {
			want[feature.Bin(net.bins, size)] += p
		}
		got := make([]float64, len(net.bins))
		for range samples {
			st := stream{history: c.history}
			size, ok := net.floored(&sc, &st, rng, c.direction, c.minWire, c.maxWire)
			if !ok {
				t.Fatal("network output unusable")
			}
			got[feature.Bin(net.bins, size)] += 1 / float64(samples)
		}
		distance := 0.0
		for i := range got {
			distance += math.Abs(got[i]-want[i]) / 2
		}
		if distance > 0.03 {
			t.Errorf("%+v: bin histogram %.4f from the exact distribution", c, distance)
		}
	}
}

// leakRow is one conditional distribution of sizes, with the prior mass on it.
type leakRow struct {
	mass float64
	p    []float64
}

// mutualInformation returns I(T;W) in bits for rows of P(w | t) weighted by
// the prior: sum over rows of mass * KL(P(.|t) || P(.)).
func mutualInformation(rows []leakRow) float64 {
	marginal := make([]float64, len(rows[0].p))
	for _, r := range rows {
		for w, p := range r.p {
			marginal[w] += r.mass * p
		}
	}
	info := 0.0
	for _, r := range rows {
		for w, p := range r.p {
			if p > 0 {
				info += r.mass * p * math.Log2(p/marginal[w])
			}
		}
	}
	return info
}

// leakPrior is a prior over envelope lengths below a limit.
type leakPrior struct {
	name string
	mass map[int]float64
}

// leakPriors returns the priors of the exact leak check at maxWire: uniform
// lengths, a WireGuard-like mix, random sparse priors, and two-point priors
// inside and across floor classes.
func leakPriors(maxWire int, r *rand.Rand) []leakPrior {
	normalise := func(m map[int]float64) map[int]float64 {
		total := 0.0
		for _, v := range m {
			total += v
		}
		for k := range m {
			m[k] /= total
		}
		return m
	}
	uniform := func(lo, hi int) map[int]float64 {
		m := map[int]float64{}
		for t := lo; t <= hi && t < maxWire; t++ {
			m[t] = 1
		}
		return m
	}
	var priors []leakPrior
	priors = append(priors, leakPrior{"uniform", normalise(uniform(1, maxWire-1))})
	priors = append(priors, leakPrior{"uniform from 48", normalise(uniform(48, maxWire-1))})
	mix := map[int]float64{}
	add := func(weight float64, m map[int]float64) {
		total := 0.0
		for _, v := range m {
			total += v
		}
		for k, v := range m {
			mix[k] += weight * v / total
		}
	}
	add(0.35, uniform(119, 139))               // TCP acknowledgements in WireGuard
	add(0.05, map[int]float64{79: 1})          // keepalives
	add(0.02, map[int]float64{139: 1, 195: 1}) // handshakes
	add(0.20, uniform(139, 379))
	add(0.15, uniform(379, 1079))
	add(0.23, map[int]float64{min(1359, maxWire-1): 1}) // full packets
	priors = append(priors, leakPrior{"WireGuard mix", normalise(mix)})
	for i := range 25 {
		m := map[int]float64{}
		for range 2 + r.IntN(63) {
			m[1+r.IntN(maxWire-1)] += r.Float64() + 1e-3
		}
		priors = append(priors, leakPrior{"random " + strconv.Itoa(i), normalise(m)})
	}
	// Two-point priors: both ends of each floor class, and across classes.
	classes := map[int][]int{}
	for t := 1; t < maxWire; t++ {
		classes[BucketFloor(t, maxWire)] = append(classes[BucketFloor(t, maxWire)], t)
	}
	for floor, members := range classes {
		if len(members) > 1 {
			priors = append(priors, leakPrior{"same floor " + strconv.Itoa(floor), map[int]float64{members[0]: 0.5, members[len(members)-1]: 0.5}})
		}
	}
	priors = append(priors, leakPrior{"across floors", map[int]float64{1: 0.5, maxWire - 1: 0.5}})
	return priors
}

// floorEntropy returns H(F) = I(T;F) in bits: the entropy of the prior's mass
// on floors.
func floorEntropy(prior map[int]float64, maxWire int) float64 {
	mass := map[int]float64{}
	for t, v := range prior {
		mass[BucketFloor(t, maxWire)] += v
	}
	h := 0.0
	for _, v := range mass {
		if v > 0 {
			h -= v * math.Log2(v)
		}
	}
	return h
}

// TestFloorExactLeak is the exact half of the leak bound. From exact size
// distributions (not samples) it computes, for 30+ priors over lengths, every
// limit of floorLimits, both directions and several network states,
// I(T;W) of the floor, I(T;D) of the default bucket padding and
// I(T;F) = H(F) of the deterministic bucket, and requires I(T;W) <= I(T;D) and
// I(T;W) <= H(F): the floor leaks no more than the default padding and at most
// the deterministic bucket. (The default itself can exceed H(F): without a
// bucket in range it adds 0 to 32 bytes to the true length.) Priors inside one
// floor class must leak nothing at all.
func TestFloorExactLeak(t *testing.T) {
	m, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	net, err := newNetwork(m)
	if err != nil {
		t.Fatal(err)
	}
	sc := net.newScratch()
	r := rand.New(rand.NewPCG(30, 31))
	states := []feature.History{{}, {9, 23, 2, 17}, {24, 24, 24, 24}, {1, 1, 15, 3}}
	const tolerance = 1e-9
	worstMargin := math.Inf(1)
	for _, maxWire := range floorLimits {
		priors := leakPriors(maxWire, r)
		for direction := range uint8(2) {
			for _, history := range states {
				// The floor's rows depend on the floor alone (TestFloorIsolation),
				// so one exact row per floor value serves every length.
				floorRow := map[int][]float64{}
				for t := 1; t < maxWire; t++ {
					if f := BucketFloor(t, maxWire); floorRow[f] == nil {
						floorRow[f] = flooredDistribution(net, &sc, &history, direction, t, maxWire)
					}
				}
				for _, prior := range priors {
					floorMass, defaultRows := map[int]float64{}, []leakRow{}
					defaultMass := map[int]float64{}
					for length, mass := range prior.mass {
						floorMass[BucketFloor(length, maxWire)] += mass
						if hasBucket(length, maxWire) {
							defaultMass[BucketFloor(length, maxWire)] += mass
						} else {
							defaultRows = append(defaultRows, leakRow{mass, defaultDistribution(length, maxWire)})
						}
					}
					var floorRows []leakRow
					for f, mass := range floorMass {
						floorRows = append(floorRows, leakRow{mass, floorRow[f]})
					}
					for f, mass := range defaultMass {
						defaultRows = append(defaultRows, leakRow{mass, defaultDistribution(f, maxWire)})
					}
					floorInfo, defaultInfo := mutualInformation(floorRows), mutualInformation(defaultRows)
					bucketInfo := floorEntropy(prior.mass, maxWire)
					if floorInfo > defaultInfo+tolerance || floorInfo > bucketInfo+tolerance {
						t.Errorf("limit %d, direction %d, history %v, prior %s: floor %.12f bits, default %.12f, deterministic bucket %.12f",
							maxWire, direction, history, prior.name, floorInfo, defaultInfo, bucketInfo)
					}
					if len(floorMass) == 1 && floorInfo > 1e-12 {
						t.Errorf("limit %d, prior %s inside one floor class leaks %.3g bits", maxWire, prior.name, floorInfo)
					}
					worstMargin = min(worstMargin, defaultInfo-floorInfo, bucketInfo-floorInfo)
				}
			}
		}
	}
	t.Logf("I(T;W) <= min(I(T;D), H(F)) at %d limits, 2 directions, %d states, %d priors per limit; smallest margin %.3g bits",
		len(floorLimits), len(states), len(leakPriors(maxDatagram, rand.New(rand.NewPCG(30, 31)))), worstMargin)
}

// TestFloorLeakAgainstBareNetwork reports what the floor costs and buys
// against the bare v1 network and the default padding, from exact
// distributions at the limit of 1452 bytes, empty history, on the uniform and
// WireGuard-mix priors. The bare network is asked here as the floor asks it
// (kind Data, the first-envelope time class), so only the floor differs. Its
// only assertion is the bound; the figures are for the record.
func TestFloorLeakAgainstBareNetwork(t *testing.T) {
	m, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	net, err := newNetwork(m)
	if err != nil {
		t.Fatal(err)
	}
	sc := net.newScratch()
	priors := leakPriors(maxDatagram, rand.New(rand.NewPCG(1, 2)))[:3]
	for direction := range uint8(2) {
		for _, prior := range priors {
			var bare, floored, def []leakRow
			var meanT, meanBare, meanFloor, meanDefault float64
			mean := func(p []float64) float64 {
				e := 0.0
				for w, v := range p {
					e += float64(w) * v
				}
				return e
			}
			for length, mass := range prior.mass {
				rowBare := make([]float64, maxDatagram+1)
				addNetworkDistribution(rowBare, net, &sc, &feature.History{}, direction, uint8(cuventransport.Data), length, maxDatagram, floorArrival, 1)
				rowFloor := flooredDistribution(net, &sc, &feature.History{}, direction, length, maxDatagram)
				rowDefault := defaultDistribution(length, maxDatagram)
				bare = append(bare, leakRow{mass, rowBare})
				floored = append(floored, leakRow{mass, rowFloor})
				def = append(def, leakRow{mass, rowDefault})
				meanT += mass * float64(length)
				meanBare += mass * mean(rowBare)
				meanFloor += mass * mean(rowFloor)
				meanDefault += mass * mean(rowDefault)
			}
			iBare, iFloor, iDefault := mutualInformation(bare), mutualInformation(floored), mutualInformation(def)
			if iFloor > iDefault+1e-9 {
				t.Errorf("direction %d, %s: floor %.4f bits above the default %.4f", direction, prior.name, iFloor, iDefault)
			}
			t.Logf("direction %d, %-15s I(T;W) bits: bare network %.3f, floor %.3f, default %.3f, deterministic bucket %.3f; "+
				"padding %% of unpadded bytes: bare %.1f, floor %.1f, default %.1f",
				direction, prior.name, iBare, iFloor, iDefault, floorEntropy(prior.mass, maxDatagram),
				100*(meanBare-meanT)/meanT, 100*(meanFloor-meanT)/meanT, 100*(meanDefault-meanT)/meanT)
		}
	}
}
