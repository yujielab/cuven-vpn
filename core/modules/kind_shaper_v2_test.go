package modules

import (
	"encoding/binary"
	"errors"
	mathrand "math/rand/v2"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"

	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

func channelFiles(t *testing.T) map[string][]byte {
	t.Helper()
	_, data, err := channel.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"channel.cvch": data}
}

func TestShaperV2Package(t *testing.T) {
	files := channelFiles(t)
	m := Manifest{ID: Shaper, Version: 2, Kind: KindModel, Bounds: 2}
	p, err := NewPackage(m, files, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Manifest.Proofs) != 1 || p.Manifest.Proofs[0].Claim != channelProof {
		t.Fatalf("proofs %+v", p.Manifest.Proofs)
	}
	if err := ValidatePackage(p); err != nil {
		t.Fatalf("the built-in tables as a v2 package: %v", err)
	}
	data, _ := EncodePackage(p)
	if entry, _ := EntryFor(data, "packages/shaper-2.json"); entry.MinCore != 2 {
		t.Fatal("a v2 shaper is offered to v1 apps")
	}
	// The v1 network is not a v2 payload, and the tables are not a v1 one.
	if _, err := NewPackage(Manifest{ID: Shaper, Version: 2, Kind: KindModel, Bounds: 2}, shaperFiles(t, 0.5), nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("model.json at bounds 2: %v", err)
	}
	if _, err := NewPackage(Manifest{ID: Shaper, Version: 2, Kind: KindModel, Bounds: 1}, files, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("channel.cvch at bounds 1: %v", err)
	}
	// A stated proof result that the device's re-run does not give is refused after authentication.
	bad := p.Manifest
	bad.Proofs = []Proof{{File: "channel.cvch", Claim: channelProof, Result: "1 table", Digest: ProofDigest(channelProof, "1 table", files["channel.cvch"])}}
	q, err := NewPackage(bad, files, nil)
	if err != nil {
		t.Fatalf("structure: %v", err)
	}
	if err := ValidatePackage(q); !errors.Is(err, ErrBounds) {
		t.Fatalf("a wrong proof result: %v", err)
	}
	// Damaged tables are refused.
	broken := map[string][]byte{"channel.cvch": append([]byte(nil), files["channel.cvch"][:len(files["channel.cvch"])-3]...)}
	if _, err := NewPackage(m, broken, nil); err == nil {
		t.Fatal("damaged tables were packed")
	}
}

func TestShaperV2Activation(t *testing.T) {
	resetConsumers(t)
	pub := newPublisher(t)
	pub.add(Shaper, 2, channelFiles(t), nil)
	index, sig := pub.publish()
	app := openRegistry(t, pub)
	app.publish = true
	if _, err := app.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := app.Stage(Shaper, 2, pub.packages[packageName(Shaper, 2)]); err != nil {
		t.Fatal(err)
	}
	cmp, err := app.Evaluate(Shaper, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmp.Cases {
		t.Logf("%s: live %v %q, candidate %v %q", c.Name, c.Live.Pass, c.Live.Output, c.Candidate.Pass, c.Candidate.Output)
	}
	if len(cmp.Blocking) != 0 {
		t.Fatalf("blocking %v", cmp.Blocking)
	}
	if err := app.Activate(Shaper, 2); err != nil {
		t.Fatal(err)
	}
	// The app's process now shapes with the module's tables.
	if p, err := shaping.NewProvable(); err != nil || !p.Stats().Module {
		t.Fatalf("the module's tables are not in use: %v", err)
	}
	if err := app.Rollback(Shaper); err != nil {
		t.Fatal(err)
	}
	if p, _ := shaping.NewProvable(); p.Stats().Module {
		t.Fatal("rollback left the module's tables in use")
	}
	if err := app.Activate(Shaper, 2); err == nil {
		t.Fatal("activated a rolled-back version that is no longer staged")
	}
	if err := app.Stage(Shaper, 2, pub.packages[packageName(Shaper, 2)]); err != nil {
		t.Fatal(err)
	}
	if err := app.Activate(Shaper, 2); err != nil {
		t.Fatal(err)
	}
	// The extension imports it and uses the tables.
	blob, err := app.Export()
	if err != nil {
		t.Fatal(err)
	}
	extension, _ := Open(Options{Keys: pub.keys(), Publish: true})
	if _, err := extension.ImportWithFloor(blob, 0); err != nil {
		t.Fatal(err)
	}
	if entry := listLegacy(extension)[0]; entry.Status != StatusActive || entry.ActiveVersion != 2 {
		t.Fatalf("extension: %+v", entry)
	}
}

// The tables' cases are exact: the same case gives the same figure every time, and the overhead is the expected one.
func TestShaperV2CasesDeterministic(t *testing.T) {
	payload, err := loadShaper(channelFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range shaperDefinition().cases {
		a, b := runShaper(payload, c), runShaper(payload, c)
		if a != b || !a.Pass {
			t.Fatalf("%s: %+v then %+v", c.Name, a, b)
		}
	}
}

// The overhead the case reports (11.5 % for the built-in tables with the W1 floor map, as mode 1 sends) agrees with an
// independent estimate: the same seeded draws, floored, each envelope's row sampled directly from its weights.
func TestShaperV2OverheadIndependent(t *testing.T) {
	payload, err := loadShaper(channelFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	ch := payload.(*shaperChannel)
	var overheadCase Case
	for _, c := range shaperDefinition().cases {
		if c.Expect == expectOverhead {
			overheadCase = c
		}
	}
	got := runShaper(payload, overheadCase)
	if !strings.Contains(got.Output, "11.5%") {
		t.Fatalf("overhead output %q, want 11.5%%", got.Output)
	}
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], overheadCase.Trace.Seed)
	copy(key[8:], "cuven-modules-shaper-draws")
	draws := mathrand.New(mathrand.NewChaCha8(key))
	samples := mathrand.New(mathrand.NewPCG(1, 2))
	var base, pad float64
	for _, e := range syntheticTrace(overheadCase.Trace.Seed, overheadCase.Trace.Envelopes) {
		d := channel.FloorDraw(cuventransport.BucketSize(draws.Uint64(), e.minWire, e.maxWire), e.maxWire)
		// The envelope table of the largest limit at or below maxWire, found again here.
		var row *channel.Row
		limit := 0
		for i := range ch.file.Tables {
			tab := &ch.file.Tables[i]
			if tab.Unit != channel.UnitEnvelope || tab.Limit > e.maxWire || tab.Limit < limit {
				continue
			}
			limit, row = tab.Limit, nil
			for j := range tab.Rows {
				if tab.Rows[j].Draw == d && d <= tab.Limit {
					row = &tab.Rows[j]
				}
			}
		}
		const n = 64
		var sum float64
		for range n {
			w := d
			if row != nil {
				u := samples.Uint32N(channel.WeightTotal)
				for k, weight := range row.Weights {
					if u < weight {
						w = row.Sizes[k]
						break
					}
					u -= weight
				}
			}
			sum += float64(w)
		}
		base += float64(e.minWire)
		pad += sum/n - float64(e.minWire)
	}
	if estimate := pad / base; estimate < 0.1143 || estimate > 0.1155 { // 0.1148 floored, 0.1136 without the floor
		t.Fatalf("independent estimate %.6f, the case says 11.5 %%", estimate)
	}
}

// The load check simulates the channel floored, as mode 1 runs it: no size on the validation trace lies below its
// bucket floor (48 of 3000 would without the floor).
func TestShaperV2SimulationFloored(t *testing.T) {
	payload, err := loadShaper(channelFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	trace := syntheticTrace(validationSeed, validationEnvelopes)
	run, err := simulateChannel(payload.(*shaperChannel), trace)
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range trace {
		if floor := shaping.BucketFloor(e.minWire, e.maxWire); run.sizes[i] < floor {
			t.Fatalf("envelope %d of %d bytes sized %d, below its floor %d", i, e.minWire, run.sizes[i], floor)
		}
	}
}
