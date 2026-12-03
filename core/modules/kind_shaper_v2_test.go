package modules

import (
	"errors"
	"testing"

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
	if entry := extension.List()[0]; entry.Status != StatusActive || entry.ActiveVersion != 2 {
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
