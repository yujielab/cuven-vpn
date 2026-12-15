package modules

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// sulfurFiles returns a Sulfur payload: the built-in names head (with extraTracker added to its tracker list when
// set), throttle parameters changed by mutate and, with classifier, the U3 candidate as throttle.cvnn.
func sulfurFiles(t *testing.T, extraTracker string, mutate func(*wg.ThrottleParams), classifier bool) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	for name, data := range domainRiskFiles(t, extraTracker) {
		files["names-"+name] = data
	}
	files["throttle-params.json"] = throttleFiles(t, mutate)["params.json"]
	if classifier {
		files["throttle.cvnn"] = repoFile(t, "core/pathclass/testdata/u3-candidate.cvnn")
	}
	return files
}

func sulfurManifest(number int64) Manifest {
	return Manifest{ID: Sulfur, Version: number, Title: "Cuven Sulfur", Kind: KindModel, Notes: "测试版本", Bounds: 2}
}

func entryOf(t *testing.T, r *Registry, id string) ListEntry {
	t.Helper()
	for _, e := range r.List() {
		if e.ID == id {
			return e
		}
	}
	t.Fatalf("no entry for %s", id)
	return ListEntry{}
}

// The CI gate: the built-in heads and the U3 candidate pack into a Sulfur package that validates (structure, caps,
// proofs re-run, loads, every required case), and the names head's training evaluation meets its gate.
func TestSulfurBuiltinsPack(t *testing.T) {
	files := sulfurFiles(t, "", nil, true)
	p, err := NewPackage(sulfurManifest(2), files, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Manifest.Proofs) != 1 || p.Manifest.Proofs[0].File != "throttle.cvnn" {
		t.Fatalf("proofs %+v", p.Manifest.Proofs)
	}
	data, err := EncodePackage(p)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePackage(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePackage(parsed); err != nil {
		t.Fatal(err)
	}
	model, err := dga.Load(files["names-model.bin"])
	if err != nil {
		t.Fatal(err)
	}
	if err := checkNamesEval(model); err != nil {
		t.Fatal(err)
	}
	t.Logf("names FPR %v, recall %v", model.Meta["benignTestFPR"], model.Meta["syntheticRecall"])
	// The built-in definition's cases: the 7 names cases run in the app, the 3 throttle cases everywhere.
	def := definitions[Sulfur]
	names, windows := 0, 0
	for _, c := range def.cases {
		switch {
		case c.Window != nil && c.Site == "":
			windows++
		case c.Window == nil && c.Site == CaseSiteApp:
			names++
		}
	}
	if names != 7 || windows != 3 || len(def.cases) != 10 {
		t.Fatalf("built-in cases: %d names, %d windows, %d in all", names, windows, len(def.cases))
	}
}

// Each head's cap applies to that head's own files: the names head may be far larger than the extension cap, the
// throttle head may not exceed 32 KiB, and the names head stops at 512 KiB.
func TestSulfurHeadCaps(t *testing.T) {
	files := sulfurFiles(t, "", nil, false)
	files["names-wellknown.txt"] = bytes.Repeat([]byte("a"), 300<<10)
	if _, err := NewPackage(sulfurManifest(2), files, nil); err != nil {
		t.Fatalf("a 300 KiB names head: %v", err)
	}
	files["names-wellknown.txt"] = bytes.Repeat([]byte("a"), 520<<10)
	if _, err := NewPackage(sulfurManifest(2), files, nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a names head above 512 KiB: %v", err)
	}
	files = sulfurFiles(t, "", nil, false)
	files["throttle-params.json"] = append(files["throttle-params.json"], bytes.Repeat([]byte(" "), 33<<10)...)
	if _, err := NewPackage(sulfurManifest(2), files, nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a throttle head above 32 KiB: %v", err)
	}
	def := definitions[Sulfur]
	if def.capBytes() != 32<<10 || def.transferBytes() != (512+32)<<10 || payloadLimit(Sulfur) != def.transferBytes() {
		t.Fatalf("cap %d, transfer %d", def.capBytes(), def.transferBytes())
	}
}

// Sulfur refuses what it does not carry: names.cvnn (reserved: the names head is not a network), a trace case (no
// shaping head), a domain case that would run in the extension, and a BoundsVersion 1 package.
func TestSulfurRefusals(t *testing.T) {
	files := sulfurFiles(t, "", nil, false)
	files["names.cvnn"] = []byte("x")
	if _, err := NewPackage(sulfurManifest(2), files, nil); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "names.cvnn") {
		t.Fatalf("names.cvnn: %v", err)
	}
	files = sulfurFiles(t, "", nil, false)
	for name, c := range map[string]Case{
		"trace":         {Name: "t", Input: "x", Expect: expectBounds, Trace: &TraceCase{Seed: 1, Envelopes: 100}},
		"domain in ext": {Name: "d", Input: "www.example.com", Expect: expectBenign},
	} {
		if _, err := NewPackage(sulfurManifest(2), files, []Case{c}); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := sulfurManifest(2)
	m.Bounds = 1
	if _, err := NewPackage(m, files, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("bounds 1: %v", err)
	}
	for _, name := range []string{"names-model.bin", "throttle-params.json"} {
		short := sulfurFiles(t, "", nil, false)
		delete(short, name)
		if _, err := NewPackage(sulfurManifest(2), short, nil); !errors.Is(err, ErrFormat) {
			t.Errorf("without %s: %v", name, err)
		}
	}
}

// The names head's evaluation gate: a model whose Meta reports too many false positives or too low a recall is
// refused, as is one without an evaluation.
func TestSulfurNamesEvalGate(t *testing.T) {
	for name, meta := range map[string]map[string]any{
		"fpr":     {"benignTestFPR": 0.02, "syntheticRecall": 0.95},
		"recall":  {"benignTestFPR": 0.005, "syntheticRecall": 0.8},
		"missing": {},
	} {
		model, err := dga.Load(repoFile(t, "core/exempt/clean/dga/model.bin"))
		if err != nil {
			t.Fatal(err)
		}
		model.Meta = meta
		data, err := model.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		files := sulfurFiles(t, "", nil, false)
		files["names-model.bin"] = data
		if _, err := loadSulfur(files, false); !errors.Is(err, ErrBounds) {
			t.Errorf("%s: %v", name, err)
		}
		// The extension never reads the names head, so it does not judge it either.
		if _, err := loadSulfur(files, true); err != nil {
			t.Errorf("%s in the extension: %v", name, err)
		}
	}
}

// Case routing: a window goes to the throttle head, a bare domain to the names head, a trace nowhere.
func TestSulfurCaseRouting(t *testing.T) {
	payload, err := loadSulfur(sulfurFiles(t, testTracker, nil, false), false)
	if err != nil {
		t.Fatal(err)
	}
	window := Case{Name: "w", Expect: expectLoss, Window: &WindowCase{Sent: 10000, Lost: 300, Received: 10000, SRTTMs: 40, MinRTTMs: 38}}
	if r := runSulfur(payload, window); !r.Pass || !strings.Contains(r.Output, "丢包") {
		t.Fatalf("window: %+v", r)
	}
	if r := runSulfur(payload, Case{Name: "n", Input: "api." + testTracker, Expect: "tracker", Site: CaseSiteApp}); !r.Pass {
		t.Fatalf("names: %+v", r)
	}
	if r := runSulfur(payload, Case{Name: "s", Expect: expectBounds, Trace: &TraceCase{Seed: 1, Envelopes: 100}}); r.Pass {
		t.Fatalf("trace: %+v", r)
	}
	ext, err := loadSulfur(sulfurFiles(t, testTracker, nil, false), true)
	if err != nil {
		t.Fatal(err)
	}
	if ext.(*sulfurPayload).names != nil {
		t.Fatal("the extension decoded the names head")
	}
	if r := runSulfur(ext, Case{Name: "n", Input: "www.example.com", Expect: expectBenign, Site: CaseSiteApp}); r.Pass {
		t.Fatalf("a names case without the names head: %+v", r)
	}
	if r := runSulfur(ext, window); !r.Pass {
		t.Fatalf("window in the extension: %+v", r)
	}
}

// Until Sulfur is enabled the legacy modules behave exactly as before; enabling Sulfur v2 makes its heads supersede
// domain-risk and throttle; a restart keeps that; 撤销 re-applies the legacy modules exactly.
func TestSulfurSupersedesAndRollsBack(t *testing.T) {
	resetConsumers(t)
	pub := newPublisher(t)
	pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2 }), nil)
	pub.add(Sulfur, 2, sulfurFiles(t, testTracker, func(p *wg.ThrottleParams) { p.TrialGain = 2.5 }, true), nil)
	r, err := Open(Options{Dir: t.TempDir(), Keys: pub.keys(), Now: func() time.Time { return testNow }, Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	index, sig := pub.publish()
	check, err := r.CheckIndex(index, sig)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(check.Available, func(a Available) bool { return a.ID == Sulfur && a.Newer }) {
		t.Fatalf("available %+v", check.Available)
	}
	for _, id := range []string{Throttle, Sulfur} {
		if err := r.Stage(id, 2, pub.packages[packageName(id, 2)]); err != nil {
			t.Fatalf("stage %s: %v", id, err)
		}
	}
	if err := r.Activate(Throttle, 2); err != nil {
		t.Fatal(err)
	}
	legacy := func(when string) {
		t.Helper()
		if gain := wg.CurrentThrottleParams().TrialGain; gain != 2 || trackerFlagged() {
			t.Fatalf("%s: gain %v, tracker flagged %v", when, gain, trackerFlagged())
		}
		s := entryOf(t, r, Sulfur)
		if s.Status == StatusActive || entryOf(t, r, Throttle).SupersededBy != "" || entryOf(t, r, DomainRisk).SupersededBy != "" {
			t.Fatalf("%s: %+v", when, s)
		}
		if !slices.Equal(s.Supersedes, []string{DomainRisk, Throttle}) || len(s.Heads) != 2 ||
			s.Heads[0] != (HeadEntry{ID: "names", Job: "识别可疑域名", Site: SiteApp, Module: DomainRisk, Version: 1}) ||
			s.Heads[1] != (HeadEntry{ID: "throttle", Job: "发现限速", Site: SiteExtension, Module: Throttle, Version: 2}) {
			t.Fatalf("%s: heads %+v, supersedes %v", when, s.Heads, s.Supersedes)
		}
	}
	legacy("before Sulfur")
	// Sulfur's built-in v1 evaluates against the legacy payloads in use.
	cmp, err := r.Evaluate(Sulfur, 2)
	if err != nil || len(cmp.Blocking) != 0 || cmp.Live.Version != 1 || cmp.Candidate.Passed != cmp.Candidate.Total {
		t.Fatalf("evaluate: %+v, %v", cmp, err)
	}
	if err := r.Activate(Sulfur, 2); err != nil {
		t.Fatal(err)
	}
	enabled := func(r *Registry, when string) {
		t.Helper()
		if gain := wg.CurrentThrottleParams().TrialGain; gain != 2.5 || !trackerFlagged() {
			t.Fatalf("%s: gain %v, tracker flagged %v", when, gain, trackerFlagged())
		}
		if entryOf(t, r, Throttle).SupersededBy != Sulfur || entryOf(t, r, DomainRisk).SupersededBy != Sulfur ||
			entryOf(t, r, Shaper).SupersededBy != "" {
			t.Fatalf("%s: superseded rows", when)
		}
		if s := entryOf(t, r, Sulfur); s.Status != StatusActive || s.Heads[0].Module != Sulfur || s.Heads[1].Version != 2 {
			t.Fatalf("%s: %+v", when, s)
		}
	}
	enabled(r, "after enabling")
	// Rolling back a superseded legacy module changes its row, not what runs.
	r = reopen(t, r, true)
	enabled(r, "after a restart")
	if err := r.Rollback(Sulfur); err != nil {
		t.Fatal(err)
	}
	legacy("after 撤销")
}

// A stored Sulfur package that no longer verifies falls back to the built-in v1, which re-applies the legacy modules.
func TestSulfurFallbackRestoresLegacy(t *testing.T) {
	resetConsumers(t)
	pub := newPublisher(t)
	pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2 }), nil)
	pub.add(Sulfur, 2, sulfurFiles(t, "", func(p *wg.ThrottleParams) { p.TrialGain = 2.5 }, false), nil)
	r, err := Open(Options{Dir: t.TempDir(), Keys: pub.keys(), Now: func() time.Time { return testNow }, Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	index, sig := pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{Throttle, Sulfur} {
		if err := r.Stage(id, 2, pub.packages[packageName(id, 2)]); err != nil {
			t.Fatal(err)
		}
		if err := r.Activate(id, 2); err != nil {
			t.Fatal(err)
		}
	}
	if gain := wg.CurrentThrottleParams().TrialGain; gain != 2.5 {
		t.Fatalf("gain %v", gain)
	}
	path := r.path(packageFileName(Sulfur, 2))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte(`"version": 2`), []byte(`"version": 2 `), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	again := reopen(t, r, true)
	if s := entryOf(t, again, Sulfur); s.Status != StatusFallback || s.Reason == "" {
		t.Fatalf("sulfur %+v", s)
	}
	if gain := wg.CurrentThrottleParams().TrialGain; gain != 2 || entryOf(t, again, Throttle).SupersededBy != "" {
		t.Fatalf("after the fallback: gain %v", gain)
	}
}

// The extension checks the signature and the hash of the whole package and decodes only the throttle head: a signed
// package whose names model the app would refuse is admitted there, its names bytes never parsed, and only the
// throttle head counts against the extension's inflated total. The app refuses the same package at staging.
func TestSulfurExtensionNeverDecodesNames(t *testing.T) {
	resetConsumers(t)
	pub := newPublisher(t)
	files := sulfurFiles(t, "", func(p *wg.ThrottleParams) { p.TrialGain = 2.5 }, true)
	files["names-model.bin"] = bytes.Repeat([]byte{0xA5}, 4096) // not a model: dga.Load refuses it
	data := pub.add(Sulfur, 2, files, nil)
	index, sig := pub.publish()

	app := openRegistry(t, pub)
	if _, err := app.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := app.Stage(Sulfur, 2, data); !errors.Is(err, ErrFormat) {
		t.Fatalf("the app staged a package with a broken names head: %v", err)
	}

	extension, err := Open(Options{Keys: pub.keys(), Now: func() time.Time { return testNow }, Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	head := &SignedIndex{Index: index, Sig: sig}
	if _, err := extension.AdmitWithFloor(head, []ImportPackage{{Index: *head, Data: data}}, 0); err != nil {
		t.Fatal(err)
	}
	if s := entryOf(t, extension, Sulfur); s.Status != StatusActive || s.ActiveVersion != 2 {
		t.Fatalf("extension: %+v", s)
	}
	lm := extension.live[Sulfur]
	if lm.payload.(*sulfurPayload).names != nil || lm.inflated != len(files["throttle-params.json"])+len(files["throttle.cvnn"]) {
		t.Fatalf("names decoded %v, inflated %d", lm.payload.(*sulfurPayload).names != nil, lm.inflated)
	}
	if gain := wg.CurrentThrottleParams().TrialGain; gain != 2.5 {
		t.Fatalf("throttle head not applied: %v", gain)
	}
	// Altered names bytes break the whole package's hash, so the extension refuses it although it never reads them.
	tampered := bytes.Replace(data, []byte(`"names-model.bin"`), []byte(`"names-model.bin" `), 1)
	other, _ := Open(Options{Keys: pub.keys(), Now: func() time.Time { return testNow }})
	other.AdmitWithFloor(head, []ImportPackage{{Index: *head, Data: tampered}}, 0)
	if s := entryOf(t, other, Sulfur); s.Status != StatusFallback || s.Reason != ErrHash.Code {
		t.Fatalf("tampered names bytes: %+v", s)
	}
}

// The extension re-runs the throttle head's proof; a package whose stated proof result does not match is refused.
func TestSulfurProofRerun(t *testing.T) {
	files := sulfurFiles(t, "", nil, true)
	p, err := NewPackage(sulfurManifest(2), files, nil)
	if err != nil {
		t.Fatal(err)
	}
	def := definitions[Sulfur]
	for _, extension := range []bool{false, true} {
		if err := rerunProofs(def, p, extension); err != nil {
			t.Fatalf("extension %v: %v", extension, err)
		}
	}
	proof := p.Manifest.Proofs[0]
	proof.Result = "digest 0000000000000000"
	proof.Digest = ProofDigest(proof.Claim, proof.Result, files["throttle.cvnn"])
	p.Manifest.Proofs = []Proof{proof}
	if err := p.check(); err != nil {
		t.Fatal(err)
	}
	for _, extension := range []bool{false, true} {
		if err := rerunProofs(def, p, extension); !errors.Is(err, ErrBounds) {
			t.Fatalf("extension %v: a wrong proof result passed: %v", extension, err)
		}
	}
}

// The whole path to the extension: the app enables Sulfur, exports the CVMX2 container (the names bytes travel, the
// hash needs them), and the extension imports it with the throttle head in use and the names head never decoded.
func TestSulfurReachesTheExtension(t *testing.T) {
	resetConsumers(t)
	pub := newPublisher(t)
	pub.add(Sulfur, 2, sulfurFiles(t, testTracker, func(p *wg.ThrottleParams) { p.TrialGain = 2.5 }, true), nil)
	app := openRegistry(t, pub)
	index, sig := pub.publish()
	if _, err := app.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := app.Stage(Sulfur, 2, pub.packages[packageName(Sulfur, 2)]); err != nil {
		t.Fatal(err)
	}
	if err := app.Activate(Sulfur, 2); err != nil {
		t.Fatal(err)
	}
	container, err := app.ExportV2()
	if err != nil {
		t.Fatal(err)
	}
	extension, err := Open(Options{Keys: pub.keys(), Now: func() time.Time { return testNow }, Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := extension.ImportWithFloor(container, 0); err != nil {
		t.Fatal(err)
	}
	if s := entryOf(t, extension, Sulfur); s.Status != StatusActive || s.ActiveVersion != 2 {
		t.Fatalf("extension: %+v", s)
	}
	if extension.live[Sulfur].payload.(*sulfurPayload).names != nil {
		t.Fatal("the extension decoded the names head")
	}
	if gain := wg.CurrentThrottleParams().TrialGain; gain != 2.5 || entryOf(t, extension, Throttle).SupersededBy != Sulfur {
		t.Fatalf("extension throttle: gain %v", gain)
	}
	t.Logf("container %d bytes", len(container))
}
