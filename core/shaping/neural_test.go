package shaping

import (
	"bytes"
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// testModel returns a valid model with random parameters.
func testModel(t testing.TB, seed uint64, hidden ...int) *Model {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, seed+1))
	m := &Model{
		Format:  ModelFormat,
		Version: ModelVersion,
		Bins:    []int{64, 96, 128, 192, 256, 512, 1024, 1251, 1252, 1451, cuventransport.MaxDatagramSize},
	}
	sizes := append([]int{InputSize(len(m.Bins))}, hidden...)
	sizes = append(sizes, len(m.Bins))
	for i := 0; i+1 < len(sizes); i++ {
		layer := Layer{Inputs: sizes[i], Outputs: sizes[i+1], Activation: activationTanh}
		if i+2 == len(sizes) {
			layer.Activation = activationLinear
		}
		for range layer.Inputs * layer.Outputs {
			layer.Weights = append(layer.Weights, r.NormFloat64())
		}
		for range layer.Outputs {
			layer.Biases = append(layer.Biases, r.NormFloat64())
		}
		m.Layers = append(m.Layers, layer)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

func encodeModel(t testing.TB, m *Model) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := m.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func checkRange(t testing.TB, size, minWire, maxWire int) {
	t.Helper()
	if minWire <= maxWire {
		if size < minWire || size > maxWire {
			t.Fatalf("TargetSize = %d outside [%d, %d]", size, minWire, maxWire)
		}
	} else if size != minWire {
		t.Fatalf("TargetSize = %d with minWire %d > maxWire %d", size, minWire, maxWire)
	}
}

// checkFloored checks a Neural result: checkRange, and with room to pad never
// below BucketFloor.
func checkFloored(t testing.TB, size, minWire, maxWire int) {
	t.Helper()
	checkRange(t, size, minWire, maxWire)
	if maxWire > minWire && minWire >= 1 && minWire < cuventransport.MaxDatagramSize {
		if floor := BucketFloor(minWire, min(maxWire, cuventransport.MaxDatagramSize)); size < floor {
			t.Fatalf("TargetSize = %d below the floor %d of [%d, %d]", size, floor, minWire, maxWire)
		}
	}
}

func TestDefaultModelIsLabelledSynthetic(t *testing.T) {
	n, err := NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	if n.Fallbacks() != 0 {
		t.Fatal("fresh policy reports fallbacks")
	}
	m, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Description, "SYNTHETIC") || !strings.Contains(m.Description, "unverified") {
		t.Fatalf("default model description is not labelled honestly: %q", m.Description)
	}
	if m.Training == nil || !strings.Contains(m.Training.Command, "-synthetic-target") || len(m.Training.Evaluation) != 3 {
		t.Fatalf("default model lacks its training record: %+v", m.Training)
	}
	neural, bucket := m.Training.Evaluation[0], m.Training.Evaluation[1]
	if neural.Policy != "neural" || bucket.Policy != "bucket" || neural.HeldOutAccuracy > bucket.HeldOutAccuracy {
		t.Fatalf("default model evaluation %+v", m.Training.Evaluation)
	}
	// DefaultModel returns a copy.
	m.Bins[0] = 1
	again, _ := DefaultModel()
	if again.Bins[0] == 1 {
		t.Fatal("DefaultModel shares state")
	}
}

func TestTargetSizeStaysInRange(t *testing.T) {
	policies := map[string]cuventransport.SizePolicy{}
	if n, err := NewNeural(); err != nil {
		t.Fatal(err)
	} else {
		policies["default"] = n
	}
	for name, hidden := range map[string][]int{"linear": nil, "one": {8}, "two": {16, 16}} {
		n, err := NewNeuralFromModel(testModel(t, 7, hidden...))
		if err != nil {
			t.Fatal(err)
		}
		policies[name] = n
	}
	for name, policy := range policies {
		for minWire := 48; minWire <= cuventransport.MaxDatagramSize; minWire += 7 {
			for _, maxWire := range []int{minWire, minWire + 1, minWire + 40, 1232, cuventransport.MaxDatagramSize, 5000} {
				for _, kind := range []cuventransport.Kind{cuventransport.Data, cuventransport.Probe, cuventransport.ProbeAck} {
					for direction := range cuventransport.Direction(2) {
						size := policy.TargetSize(direction, kind, minWire, maxWire)
						checkFloored(t, size, minWire, maxWire)
						if size > cuventransport.MaxDatagramSize && minWire <= cuventransport.MaxDatagramSize {
							t.Fatalf("%s: size %d exceeds the datagram limit", name, size)
						}
					}
				}
			}
		}
	}
}

func FuzzTargetSize(f *testing.F) {
	for _, seed := range [][4]int{
		{0, 1, 63, 1452}, {1, 3, 63, 63}, {0, 1, 1452, 1452}, {1, 1, 1405, 1452}, {0, 2, 79, 80},
		{0, 1, -5, 10}, {0, 1, 2000, 3000}, {1, 1, 100, 50}, {7, 9, 100, 1452}, {0, 1, 0, 1452},
		{0, 1, math.MinInt, math.MaxInt}, {1, 1, 1451, math.MaxInt},
	} {
		f.Add(uint8(seed[0]), uint8(seed[1]), seed[2], seed[3])
	}
	n, err := NewNeural()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, direction, kind uint8, minWire, maxWire int) {
		size := n.TargetSize(cuventransport.Direction(direction), cuventransport.Kind(kind), minWire, maxWire)
		checkFloored(t, size, minWire, maxWire)
		if minWire < cuventransport.MaxDatagramSize && size > cuventransport.MaxDatagramSize {
			t.Fatalf("size %d exceeds the datagram limit", size)
		}
	})
}

func TestPolicyPadsAndVaries(t *testing.T) {
	n, err := NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	m, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	// Variation is checked on a seeded Simulator, which samples exactly like
	// Neural but deterministically. Near the datagram limit the default model
	// puts most of its mass on the largest bin, so a live Neural legitimately
	// returns a single size for 400 draws in about 2% of runs.
	s, err := NewSimulator(m, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		direction cuventransport.Direction
		kind      cuventransport.Kind
		minWire   int
	}{
		{cuventransport.ClientToServer, cuventransport.Data, 143},
		{cuventransport.ServerToClient, cuventransport.Data, 1359},
		{cuventransport.ClientToServer, cuventransport.Probe, 63},
		{cuventransport.ServerToClient, cuventransport.ProbeAck, 63},
	} {
		seen := map[int]bool{}
		for i := range 400 {
			size := n.TargetSize(test.direction, test.kind, test.minWire, cuventransport.MaxDatagramSize)
			checkFloored(t, size, test.minWire, cuventransport.MaxDatagramSize)
			simulated, ok := s.TargetSize(test.direction, test.kind, test.minWire, cuventransport.MaxDatagramSize, time.Duration(i)*time.Millisecond)
			if !ok {
				t.Fatalf("%+v: simulator output unusable", test)
			}
			checkRange(t, simulated, test.minWire, cuventransport.MaxDatagramSize)
			seen[simulated] = true
		}
		if len(seen) < 2 {
			t.Errorf("%+v: only sizes %v", test, seen)
		}
	}
	if fallbacks := n.Fallbacks(); fallbacks != 0 {
		t.Errorf("%d calls fell back to the default policy", fallbacks)
	}
}

func TestLoadModelRoundTrip(t *testing.T) {
	m := testModel(t, 3, 12, 6)
	m.Description = "test <model>"
	m.Training = &TrainingInfo{Tool: "t", Command: "c -x <file>", Seed: 9, Evaluation: []Evaluation{{Policy: "neural", HeldOutAccuracy: 0.6}}}
	encoded := encodeModel(t, m)
	if !bytes.Contains(encoded, []byte(`"test <model>"`)) || !bytes.Contains(encoded, []byte(`"c -x <file>"`)) {
		t.Fatal("model JSON escapes HTML characters")
	}
	loaded, err := LoadModel(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, m) {
		t.Fatal("model changed in a JSON round trip")
	}
	if !bytes.Equal(encodeModel(t, loaded), encoded) {
		t.Fatal("model encoding is not stable")
	}
}

func TestLoadModelRejectsInvalid(t *testing.T) {
	valid := testModel(t, 4, 5)
	for _, test := range []struct {
		name   string
		mutate func(*Model)
	}{
		{"format", func(m *Model) { m.Format = "other" }},
		{"version", func(m *Model) { m.Version = 2 }},
		{"one bin", func(m *Model) { m.Bins = []int{cuventransport.MaxDatagramSize} }},
		{"too many bins", func(m *Model) { m.Bins = make([]int, MaxBins+1) }},
		{"decreasing bins", func(m *Model) { m.Bins[2] = m.Bins[1] }},
		{"zero bin", func(m *Model) { m.Bins[0] = 0 }},
		{"last bin", func(m *Model) { m.Bins[len(m.Bins)-1] = 1500 }},
		{"no layers", func(m *Model) { m.Layers = nil }},
		{"too many layers", func(m *Model) {
			for range MaxLayers {
				m.Layers = append([]Layer{m.Layers[0]}, m.Layers...)
			}
		}},
		{"inputs", func(m *Model) { m.Layers[0].Inputs++ }},
		{"outputs", func(m *Model) { m.Layers[1].Outputs-- }},
		{"hidden width", func(m *Model) { m.Layers[0].Outputs = MaxLayerWidth + 1 }},
		{"chain", func(m *Model) { m.Layers[1].Inputs = 4 }},
		{"activation", func(m *Model) { m.Layers[0].Activation = "relu" }},
		{"output activation", func(m *Model) { m.Layers[1].Activation = activationTanh }},
		{"weight count", func(m *Model) { m.Layers[0].Weights = m.Layers[0].Weights[1:] }},
		{"bias count", func(m *Model) { m.Layers[1].Biases = append(m.Layers[1].Biases, 0) }},
		{"large weight", func(m *Model) { m.Layers[0].Weights[3] = MaxWeight * 2 }},
		{"large bias", func(m *Model) { m.Layers[1].Biases[0] = -MaxWeight * 2 }},
		{"long description", func(m *Model) { m.Description = strings.Repeat("x", maxTextField+1) }},
	} {
		m := valid.Clone()
		test.mutate(m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: Validate accepted the model", test.name)
		}
		if _, err := NewNeuralFromModel(m); err == nil {
			t.Errorf("%s: NewNeuralFromModel accepted the model", test.name)
		}
		{
			// Encode by hand: WriteJSON refuses invalid models.
			var buf bytes.Buffer
			if err := writeUnchecked(&buf, m); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadModel(&buf); err == nil {
				t.Errorf("%s: LoadModel accepted the model", test.name)
			}
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		m := valid.Clone()
		m.Layers[1].Weights[0] = bad
		if _, err := NewNeuralFromModel(m); err == nil {
			t.Errorf("NewNeuralFromModel accepted weight %v", bad)
		}
	}
	if _, err := NewNeuralFromModel(nil); err == nil {
		t.Error("NewNeuralFromModel accepted nil")
	}

	encoded := string(encodeModel(t, valid))
	for name, input := range map[string]string{
		"empty":         "",
		"not json":      "cuven",
		"NaN literal":   strings.Replace(encoded, `"biases": [`, `"biases": [NaN, `, 1),
		"unknown field": strings.Replace(encoded, `"version": 1,`, `"version": 1, "extra": true,`, 1),
		"trailing data": encoded + "{}",
		"oversized":     encoded + strings.Repeat(" ", MaxModelSize),
		"wrong type":    strings.Replace(encoded, `"version": 1,`, `"version": "1",`, 1),
	} {
		if _, err := LoadModel(strings.NewReader(input)); err == nil {
			t.Errorf("%s: LoadModel accepted the input", name)
		}
	}
	if _, err := LoadModel(strings.NewReader(encoded + "\n\n")); err != nil {
		t.Errorf("LoadModel rejected trailing whitespace: %v", err)
	}
}

// writeUnchecked encodes a model without validating it.
func writeUnchecked(buf *bytes.Buffer, m *Model) error {
	encoded, err := marshal(m, "")
	if err != nil {
		return err
	}
	buf.Write(encoded)
	return nil
}

func TestNeuralUsesPrivateCopy(t *testing.T) {
	m := testModel(t, 5, 4)
	n, err := NewNeuralFromModel(m)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Layers[0].Weights {
		m.Layers[0].Weights[i] = math.NaN()
	}
	m.Bins[0] = 0
	for range 100 {
		checkFloored(t, n.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, 1452), 100, 1452)
	}
	if n.Fallbacks() != 0 {
		t.Fatal("changes to the source model reached the policy")
	}
}

func TestNaNFallsBackToDefaultPolicy(t *testing.T) {
	for _, hidden := range [][]int{nil, {6}, {6, 6}} {
		n, err := NewNeuralFromModel(testModel(t, 6, hidden...))
		if err != nil {
			t.Fatal(err)
		}
		// Corrupt the private copy as memory corruption or a bug would.
		if len(n.net.rest) > 0 {
			n.net.rest[len(n.net.rest)-1].biases[3] = math.NaN()
		} else {
			for i := range n.net.firstT {
				n.net.firstT[i] = math.Inf(1)
			}
		}
		// Up to 1232 every bucket draw lies below 1452, so the network is
		// asked on every call; a draw of maxWire would leave it nothing to
		// choose.
		calls := 0
		for minWire := 48; minWire <= 1232; minWire += 11 {
			size := n.TargetSize(cuventransport.ServerToClient, cuventransport.Data, minWire, cuventransport.MaxDatagramSize)
			checkFloored(t, size, minWire, cuventransport.MaxDatagramSize)
			calls++
		}
		if n.Fallbacks() == 0 {
			t.Fatalf("hidden %v: no fallback after NaN", hidden)
		}
		if len(n.net.rest) == 0 && n.Fallbacks() != uint64(calls) {
			t.Fatalf("fallbacks = %d of %d", n.Fallbacks(), calls)
		}
	}
	// An invalid direction is also answered by the bucket draw.
	n, _ := NewNeural()
	checkFloored(t, n.TargetSize(7, cuventransport.Data, 100, 1452), 100, 1452)
	if n.Fallbacks() != 1 {
		t.Fatal("invalid direction not counted as fallback")
	}
}

func TestNeuralConcurrentUse(t *testing.T) {
	n, err := NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				minWire := 63 + (i*37+g*101)%1389
				direction := cuventransport.Direction(i & 1)
				size := n.TargetSize(direction, cuventransport.Data, minWire, cuventransport.MaxDatagramSize)
				if size < BucketFloor(minWire, cuventransport.MaxDatagramSize) || size > cuventransport.MaxDatagramSize {
					t.Errorf("size %d for minWire %d", size, minWire)
					return
				}
			}
		}()
	}
	wg.Wait()
	if n.Fallbacks() != 0 {
		t.Fatalf("fallbacks = %d", n.Fallbacks())
	}
}

func TestTargetSizeDoesNotAllocate(t *testing.T) {
	n, err := NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	minWire := 63
	allocs := testing.AllocsPerRun(2000, func() {
		n.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, cuventransport.MaxDatagramSize)
		minWire = 63 + (minWire*31)%1380
	})
	if allocs != 0 {
		t.Fatalf("TargetSize allocates %v times per call", allocs)
	}
}

func TestInterArrivalTimeReachesModel(t *testing.T) {
	m := testModel(t, 8)
	// Make the model prefer the top bin only for the shortest gaps.
	k := len(m.Bins)
	layer := &m.Layers[0]
	clear(layer.Weights)
	clear(layer.Biases)
	interArrival := InputSize(k) - InterArrivalBuckets
	layer.Weights[(k-1)*layer.Inputs+interArrival] = 50
	// The bare network, as the trainer and the module cases run it, reads
	// the inter-arrival time.
	s, err := NewSimulator(m, [32]byte{8})
	if err != nil {
		t.Fatal(err)
	}
	var at time.Duration
	top := 0
	for range 200 {
		at += 10 * time.Microsecond
		if size, _ := s.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, cuventransport.MaxDatagramSize, at); size == cuventransport.MaxDatagramSize {
			top++
		}
	}
	if top < 190 {
		t.Fatalf("back-to-back envelopes chose the top bin %d of 200 times", top)
	}
	top = 0
	for range 200 {
		at += time.Second
		if size, _ := s.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, cuventransport.MaxDatagramSize, at); size == cuventransport.MaxDatagramSize {
			top++
		}
	}
	if top > 60 {
		t.Fatalf("spaced envelopes chose the top bin %d of 200 times", top)
	}
	// The floor reads no clock: back-to-back envelopes are sized as after a
	// long pause, so the top bin keeps its unweighted share (about 1/9).
	n, err := NewNeuralFromModel(m)
	if err != nil {
		t.Fatal(err)
	}
	top = 0
	for range 200 {
		if n.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, cuventransport.MaxDatagramSize) == cuventransport.MaxDatagramSize {
			top++
		}
	}
	if top > 60 {
		t.Fatalf("the floored policy chose the top bin %d of 200 back-to-back times: it reads the clock", top)
	}
}

func TestSimulatorIsDeterministic(t *testing.T) {
	m := testModel(t, 9, 8)
	run := func(seed byte) []int {
		s, err := NewSimulator(m, [32]byte{seed})
		if err != nil {
			t.Fatal(err)
		}
		var sizes []int
		for i := range 500 {
			minWire := 63 + (i*53)%1389
			size, ok := s.TargetSize(cuventransport.Direction(i%2), cuventransport.Data, minWire, cuventransport.MaxDatagramSize,
				time.Duration(i)*time.Millisecond)
			if !ok {
				t.Fatal("simulator failed")
			}
			checkRange(t, size, minWire, cuventransport.MaxDatagramSize)
			sizes = append(sizes, size)
		}
		return sizes
	}
	if a, b := run(1), run(1); !reflect.DeepEqual(a, b) {
		t.Fatal("equal seeds gave different sizes")
	}
	if a, b := run(1), run(2); reflect.DeepEqual(a, b) {
		t.Fatal("different seeds gave equal sizes")
	}
	s, _ := NewSimulator(m, [32]byte{})
	if size, ok := s.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 1452, 1452, 0); ok || size != 1452 {
		t.Fatal("simulator padded a full envelope")
	}
	if _, err := NewSimulator(&Model{}, [32]byte{}); err == nil {
		t.Fatal("NewSimulator accepted an invalid model")
	}
}

func TestCodecWithNeuralPolicy(t *testing.T) {
	n, err := NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{9}, cuventransport.KeySize)
	sender, err := cuventransport.NewCodecVersion(key, cuventransport.Version3)
	if err != nil {
		t.Fatal(err)
	}
	sender = sender.WithSizePolicy(n)
	receiver, _ := cuventransport.NewCodecVersion(key, cuventransport.Version3)
	for _, size := range []int{1, 32, 148, 600, 1312, cuventransport.MaxPayloadSize} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		packet, err := sender.Seal(cuventransport.ClientToServer, cuventransport.Data, payload)
		if err != nil {
			t.Fatal(err)
		}
		if len(packet) < size+47 || len(packet) > cuventransport.MaxDatagramSize {
			t.Fatalf("envelope of %d bytes for a %d-byte payload", len(packet), size)
		}
		kind, opened, err := receiver.Open(cuventransport.ClientToServer, packet)
		if err != nil || kind != cuventransport.Data || !bytes.Equal(opened, payload) {
			t.Fatalf("round trip failed: %v", err)
		}
		limited, err := sender.SealLimit(cuventransport.ClientToServer, cuventransport.Data, payload, size+60)
		if err != nil || len(limited) > max(size+60, size+47) {
			t.Fatalf("SealLimit produced %d bytes: %v", len(limited), err)
		}
	}
}

func BenchmarkNeuralTargetSize(b *testing.B) {
	n, err := NewNeural()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	minWire := 63
	for b.Loop() {
		n.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, cuventransport.MaxDatagramSize)
		minWire = 63 + (minWire*31)%1380
	}
}

func BenchmarkNeuralTargetSizeParallel(b *testing.B) {
	n, err := NewNeural()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		minWire := 63
		for pb.Next() {
			n.TargetSize(cuventransport.ServerToClient, cuventransport.Data, minWire, cuventransport.MaxDatagramSize)
			minWire = 63 + (minWire*31)%1380
		}
	})
}

func BenchmarkDefaultSizePolicy(b *testing.B) {
	p := cuventransport.DefaultSizePolicy()
	b.ReportAllocs()
	minWire := 63
	for b.Loop() {
		p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, cuventransport.MaxDatagramSize)
		minWire = 63 + (minWire*31)%1380
	}
}
