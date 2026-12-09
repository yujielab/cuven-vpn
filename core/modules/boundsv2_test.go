package modules

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// N8a: BoundsVersion 2 per module, the cap table, case sites, proof digests and the extension's seq floor.

func testPlan() *wg.RemedyPlan {
	return &wg.RemedyPlan{Cells: []wg.RemedyCell{
		{Class: wg.ClassClean, Gain: wg.GainAny},
		{Class: wg.ClassPoliced, Gain: wg.GainAny, Order: []wg.Remedy{wg.RemedyPort, wg.RemedyTCP}},
		{Class: wg.ClassQueue, Gain: wg.GainHigh, Order: []wg.Remedy{wg.RemedyTCP}, Return: 10 * time.Minute},
		{Class: wg.ClassQueue, Gain: wg.GainLow},
	}}
}

func throttleV2Files(t *testing.T) map[string][]byte {
	t.Helper()
	files := throttleFiles(t, nil)
	rule, err := EncodeThrottleRule(12)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := EncodeRemedyPlan(testPlan())
	if err != nil {
		t.Fatal(err)
	}
	files["rule.json"], files["plan.json"] = rule, plan
	return files
}

func TestBoundsVersionPerModule(t *testing.T) {
	if CoreVersion != 2 || BoundsVersion != 2 {
		t.Fatalf("core %d, bounds %d", CoreVersion, BoundsVersion)
	}
	// The throttle module adopts BoundsVersion 2; the others still accept only 1.
	if definitions[Throttle].maxBounds() != 2 || definitions[ExemptionGuard].maxBounds() != 1 {
		t.Fatal("per-module bounds")
	}
	guard := guardFiles(t, nil)
	if _, err := NewPackage(Manifest{ID: ExemptionGuard, Version: 2, Kind: KindRuleset, Bounds: 2}, guard, nil); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("a bounds-2 package of a bounds-1 module: %v", err)
	}
	v2 := throttleV2Files(t)
	pkg, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2}, v2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePackage(pkg); err != nil {
		t.Fatal(err)
	}
	// Optional files need bounds 2.
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 1}, v2, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("optional files at bounds 1: %v", err)
	}
	// An optional file never replaces a required one.
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2},
		map[string][]byte{"rule.json": v2["rule.json"]}, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("missing params.json: %v", err)
	}
	// minCore follows the bounds, so an older app is never offered a package it would refuse.
	data, _ := EncodePackage(pkg)
	entry, err := EntryFor(data, "packages/throttle-2.json")
	if err != nil || entry.MinCore != 2 {
		t.Fatalf("entry %+v, %v", entry, err)
	}
	v1, _ := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 1}, throttleFiles(t, nil), nil)
	data, _ = EncodePackage(v1)
	if entry, _ := EntryFor(data, "packages/throttle-2.json"); entry.MinCore != 1 {
		t.Fatalf("bounds-1 entry minCore %d", entry.MinCore)
	}
}

func TestThrottleOptionalFields(t *testing.T) {
	payload, err := loadThrottle(throttleV2Files(t))
	if err != nil {
		t.Fatal(err)
	}
	p := payload.(wg.ThrottleParams)
	if p.MinLost != 12 || p.Plan == nil || len(p.Plan.Cells) != 4 {
		t.Fatalf("loaded %+v", p)
	}
	if cell, ok := p.Plan.Lookup(wg.ClassQueue, wg.GainHigh); !ok || cell.Return != 10*time.Minute {
		t.Fatalf("queue/high %+v", cell)
	}
	if cell, ok := p.Plan.Lookup(wg.ClassPoliced, wg.GainLow); !ok || len(cell.Order) != 2 {
		t.Fatalf("policed falls back to its any cell: %+v", cell)
	}
	if _, ok := p.Plan.Lookup(wg.ClassHeld, wg.GainAny); ok {
		t.Fatal("a class without cells has a cell")
	}
	params := throttleParams(p)
	if last := params[len(params)-1]; last.Key != "minLost" || last.Value != 12 || last.Min != minLostMin || last.Max != minLostMax {
		t.Fatalf("minLost param %+v", last)
	}
	if len(throttleParams(wg.DefaultThrottleParams())) != len(throttleRanges) {
		t.Fatal("minLost listed without a module setting it")
	}
	// The controller reads it: 7 of 300 lost is suspect under R1, not with minLost 12.
	w := wg.WindowSample{PacketsSent: 300, PacketsLost: 7, PacketsReceived: 300, Elapsed: 10 * time.Second}
	if !wg.AssessWindow(wg.DefaultThrottleParams(), w).Loss || wg.AssessWindow(p, w).Loss {
		t.Fatal("minLost is not in effect")
	}

	bad := func(name string, mutate func(files map[string][]byte)) {
		t.Helper()
		files := throttleV2Files(t)
		mutate(files)
		if _, err := loadThrottle(files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	plan := func(p *wg.RemedyPlan) []byte {
		data, err := EncodeRemedyPlan(p)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	bad("minLost below range", func(f map[string][]byte) { f["rule.json"], _ = EncodeThrottleRule(4) })
	bad("minLost above range", func(f map[string][]byte) { f["rule.json"], _ = EncodeThrottleRule(51) })
	bad("unknown rule field", func(f map[string][]byte) { f["rule.json"] = []byte(`{"minLost":10,"x":1}`) })
	bad("remedy on a clean path", func(f map[string][]byte) {
		f["plan.json"] = plan(&wg.RemedyPlan{Cells: []wg.RemedyCell{{Class: wg.ClassClean, Gain: wg.GainAny, Order: []wg.Remedy{wg.RemedyTCP}}}})
	})
	bad("unknown remedy", func(f map[string][]byte) {
		f["plan.json"] = plan(&wg.RemedyPlan{Cells: []wg.RemedyCell{{Class: wg.ClassPoliced, Gain: wg.GainAny, Order: []wg.Remedy{"reboot"}}}})
	})
	bad("repeated remedy", func(f map[string][]byte) {
		f["plan.json"] = plan(&wg.RemedyPlan{Cells: []wg.RemedyCell{{Class: wg.ClassPoliced, Gain: wg.GainAny, Order: []wg.Remedy{wg.RemedyTCP, wg.RemedyTCP}}}})
	})
	bad("duplicate cell", func(f map[string][]byte) {
		f["plan.json"] = plan(&wg.RemedyPlan{Cells: []wg.RemedyCell{{Class: wg.ClassQueue, Gain: wg.GainAny}, {Class: wg.ClassQueue, Gain: wg.GainAny}}})
	})
	bad("unknown class", func(f map[string][]byte) {
		f["plan.json"] = plan(&wg.RemedyPlan{Cells: []wg.RemedyCell{{Class: "sunny", Gain: wg.GainAny}}})
	})
	bad("return below the verdict life", func(f map[string][]byte) {
		f["plan.json"] = plan(&wg.RemedyPlan{Cells: []wg.RemedyCell{{Class: wg.ClassQueue, Gain: wg.GainAny, Return: 30 * time.Second}}})
	})
	bad("return above the verdict maximum", func(f map[string][]byte) {
		f["plan.json"] = plan(&wg.RemedyPlan{Cells: []wg.RemedyCell{{Class: wg.ClassQueue, Gain: wg.GainAny, Return: 13 * time.Hour}}})
	})
	bad("empty plan", func(f map[string][]byte) { f["plan.json"] = []byte(`{"v":1,"cells":[]}`) })
	bad("plan version", func(f map[string][]byte) {
		f["plan.json"] = []byte(`{"v":2,"cells":[{"class":"queue","gain":"any","order":[],"returnSeconds":0}]}`)
	})
}

func TestModuleCaps(t *testing.T) {
	files := throttleV2Files(t)
	// Whitespace keeps plan.json valid JSON while it grows past the throttle cap of 32 KiB.
	files["plan.json"] = append(files["plan.json"], strings.Repeat(" ", 33<<10)...)
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2}, files, nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a package over its cap: %v", err)
	}
	// Every registered extension module's built-in fits its cap, and app-only modules have none.
	for _, reg := range Registered() {
		def := definitions[reg.ID]
		if (def.capBytes() == 0) != (reg.Site == SiteApp) {
			t.Errorf("%s: cap %d at site %s", reg.ID, def.capBytes(), reg.Site)
		}
	}
	for _, name := range []string{"shaper-1.json", "exemption-guard-1.json", "throttle-1.json"} {
		p, err := ParsePackage(repoFile(t, "modules/packages/"+name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		n := 0
		for _, f := range p.Files {
			n += len(f.Data)
		}
		if n > definitions[p.Manifest.ID].capBytes() {
			t.Errorf("%s: %d bytes over its cap", name, n)
		}
	}
}

func TestCaseSites(t *testing.T) {
	window := &WindowCase{Sent: 10000, Lost: 300, Received: 10000, SRTTMs: 40, MinRTTMs: 38}
	files := throttleFiles(t, nil)
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 1}, files,
		[]Case{{Name: "a", Expect: expectLoss, Window: window, Site: CaseSiteApp}}); !errors.Is(err, ErrFormat) {
		t.Fatalf("a case site at bounds 1: %v", err)
	}
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2}, files,
		[]Case{{Name: "a", Expect: expectLoss, Window: window, Site: "relay"}}); !errors.Is(err, ErrFormat) {
		t.Fatalf("an unknown case site: %v", err)
	}

	// Two packages with one required case each that fails (3 % loss expected clean): at site app the extension
	// skips it, at site both it refuses the package. The app runs both and refuses both.
	failing := func(site string) []Case {
		return []Case{{Name: "故意失败", Input: "3%", Required: true, Expect: expectClean, Window: window, Site: site}}
	}
	pub := newPublisher(t)
	pub.add(Throttle, 2, files, failing(CaseSiteApp))
	pub.add(Shaper, 2, shaperFiles(t, 0.5), nil)
	index, sig := pub.publish()
	app := openRegistry(t, pub)
	if _, err := app.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := app.Stage(Throttle, 2, pub.packages[packageName(Throttle, 2)]); err != nil {
		t.Fatal(err)
	}
	if err := app.Activate(Throttle, 2); !errors.Is(err, ErrRequiredCase) {
		t.Fatalf("the app activated a package failing an app case: %v", err)
	}
	extension, _ := Open(Options{Keys: pub.keys()})
	blob := handBlob(t, index, sig, pub.packages[packageName(Throttle, 2)])
	if err := extension.Import(blob); err != nil {
		t.Fatalf("the extension ran an app-only case: %v", err)
	}
	if listLegacy(extension)[3].Status != StatusActive {
		t.Fatal("not active")
	}

	pub2 := newPublisher(t)
	pub2.add(Throttle, 2, files, failing(CaseSiteBoth))
	index, sig = pub2.publish()
	extension, _ = Open(Options{Keys: pub2.keys()})
	if err := extension.Import(handBlob(t, index, sig, pub2.packages[packageName(Throttle, 2)])); err == nil {
		t.Fatal("the extension skipped a case that runs at both sites")
	}
	if entry := listLegacy(extension)[3]; entry.Status != StatusFallback || entry.Reason != ErrRequiredCase.Code {
		t.Fatalf("%+v", entry)
	}
}

// handBlob builds an export blob of packages under one index, without a head.
func handBlob(t *testing.T, index, sig []byte, packages ...[]byte) []byte {
	t.Helper()
	blob := exportBlob{V: 1, Indexes: []exportIndex{{Index: index, Sig: sig}}, Packages: []exportModule{}}
	for _, p := range packages {
		blob.Packages = append(blob.Packages, exportModule{Index: 0, Data: p})
	}
	data, err := json.Marshal(blob)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestProofs(t *testing.T) {
	cheap := func(data []byte) (string, error) { return "len=" + string(rune('0'+len(data)%10)), nil }
	def := &definition{
		id: "test", kind: KindParams, files: []string{"a.bin"}, optional: []string{"b.cvnn"}, bounds: 2,
		proofs: []proofRule{{file: "b.cvnn", claim: "monotone", check: cheap}, {file: "b.cvnn", claim: "isolation"}},
	}
	data := []byte("weights")
	pkg := func(proofs ...Proof) *Package {
		return &Package{Manifest: Manifest{Bounds: 2, Proofs: proofs}, Files: []File{{Name: "a.bin", Data: []byte("x")}, {Name: "b.cvnn", Data: data}}}
	}
	result, _ := cheap(data)
	monotone := Proof{File: "b.cvnn", Claim: "monotone", Result: result, Digest: ProofDigest("monotone", result, data)}
	isolation := Proof{File: "b.cvnn", Claim: "isolation", Result: "10^8 inputs", Digest: ProofDigest("isolation", "10^8 inputs", data)}
	if err := checkProofs(def, pkg(monotone, isolation)); err != nil {
		t.Fatal(err)
	}
	// Without the optional file, its proofs are not required (and not allowed).
	if err := checkProofs(def, &Package{Manifest: Manifest{Bounds: 2}, Files: []File{{Name: "a.bin"}}}); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		p    *Package
		want *Error
	}{
		"missing proof":   {pkg(monotone), ErrBounds},
		"duplicate proof": {pkg(monotone, isolation, isolation), ErrFormat},
		"unknown claim":   {pkg(monotone, isolation, Proof{File: "b.cvnn", Claim: "magic", Digest: ProofDigest("magic", "", data)}), ErrFormat},
		"wrong file":      {pkg(monotone, isolation, Proof{File: "a.bin", Claim: "monotone"}), ErrFormat},
		"other bytes":     {pkg(monotone, Proof{File: "b.cvnn", Claim: "isolation", Result: "10^8 inputs", Digest: ProofDigest("isolation", "10^8 inputs", []byte("other"))}), ErrHash},
		"changed result":  {pkg(monotone, Proof{File: "b.cvnn", Claim: "isolation", Result: "10^9 inputs", Digest: isolation.Digest}), ErrHash},
	} {
		if err := checkProofs(def, test.p); !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %s", name, err, test.want.Code)
		}
	}
	// A cheap claim is re-run only after authentication (rerunProofs), never in checkProofs.
	wrong := pkg(Proof{File: "b.cvnn", Claim: "monotone", Result: "len=0", Digest: ProofDigest("monotone", "len=0", data)}, isolation)
	if err := checkProofs(def, wrong); err != nil {
		t.Fatalf("checkProofs ran a check: %v", err)
	}
	if err := rerunProofs(def, wrong, false); !errors.Is(err, ErrBounds) {
		t.Fatalf("cheap re-check: %v", err)
	}
	if err := rerunProofs(def, pkg(monotone, isolation), false); err != nil {
		t.Fatal(err)
	}
	// Proofs need bounds 2.
	files := throttleFiles(t, nil)
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 1, Proofs: []Proof{monotone}}, files, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("proofs at bounds 1: %v", err)
	}
	// A module with no proof rules refuses any proof.
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2, Proofs: []Proof{{File: "params.json", Claim: "x"}}}, files, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("an unexpected proof: %v", err)
	}
}

func TestImportSeqFloor(t *testing.T) {
	resetConsumers(t)
	pub, app := fourModules(t, false)
	old, err := app.Export()
	if err != nil {
		t.Fatal(err)
	}
	// A newer index (seq 2) arrives at the app; the throttle module moves to v3 under it.
	pub.add(Throttle, 3, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2.5 }), nil)
	index, sig := pub.publish()
	if _, err := app.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := app.Stage(Throttle, 3, pub.packages[packageName(Throttle, 3)]); err != nil {
		t.Fatal(err)
	}
	if err := app.Activate(Throttle, 3); err != nil {
		t.Fatal(err)
	}
	current, err := app.Export()
	if err != nil {
		t.Fatal(err)
	}

	extension, _ := Open(Options{Keys: pub.keys()})
	floor, err := extension.ImportWithFloor(old, 0)
	if err != nil || floor != 1 {
		t.Fatalf("first import: floor %d, %v", floor, err)
	}
	floor, err = extension.ImportWithFloor(current, floor)
	if err != nil || floor != 2 || listLegacy(extension)[3].ActiveVersion != 3 {
		t.Fatalf("second import: floor %d, %v", floor, err)
	}
	// The extension re-exports the head it imported.
	if again, _ := extension.Export(); !strings.Contains(string(again), `"head"`) {
		t.Fatal("re-export without the head")
	}
	// Replaying the older blob is refused whole: every module it carries uses its built-in version.
	kept, err := extension.ImportWithFloor(old, floor)
	if !errors.Is(err, ErrRollback) || kept != floor {
		t.Fatalf("replay: floor %d, %v", kept, err)
	}
	for _, entry := range listLegacy(extension)[:4] {
		if entry.ID == DomainRisk {
			continue
		}
		if entry.Status != StatusFallback || entry.Reason != ErrRollback.Code {
			t.Fatalf("after a replay: %+v", entry)
		}
	}
	// A blob whose packages hide behind an older head is refused too.
	var parsed exportBlob
	_ = json.Unmarshal(current, &parsed)
	var oldParsed exportBlob
	_ = json.Unmarshal(old, &oldParsed)
	parsed.Head = oldParsed.Head
	mixed, _ := json.Marshal(parsed)
	if _, err := extension.ImportWithFloor(mixed, 0); !errors.Is(err, ErrRollback) {
		t.Fatalf("an index newer than the head: %v", err)
	}
	// A blob without packages means built-ins, whatever the floor.
	if kept, err := extension.ImportWithFloor([]byte(`{"v":1,"indexes":[],"packages":[]}`), floor); err != nil || kept != floor {
		t.Fatalf("an empty blob below the floor: %d, %v", kept, err)
	}
	// A blob written before N8a (no head) is admitted only before any floor exists, and never raises it.
	parsed.Head = nil
	legacy, _ := json.Marshal(parsed)
	if kept, err := extension.ImportWithFloor(legacy, 0); err != nil || kept != 0 || listLegacy(extension)[3].ActiveVersion != 3 {
		t.Fatalf("a legacy blob at floor 0: %d, %v", kept, err)
	}
	if kept, err := extension.ImportWithFloor(legacy, floor); !errors.Is(err, ErrRollback) || kept != floor {
		t.Fatalf("a legacy blob above a floor: %d, %v", kept, err)
	}
	// The attack: drop the head and append the newest signed index, which no package references, to the old blob's
	// indexes. It must not pass the floor, nor bring back the replaced throttle v2.
	oldParsed.Head = nil
	oldParsed.Indexes = append(oldParsed.Indexes, exportIndex{Index: index, Sig: sig})
	attack, _ := json.Marshal(oldParsed)
	if kept, err := extension.ImportWithFloor(attack, floor); !errors.Is(err, ErrRollback) || kept != floor {
		t.Fatalf("a headless blob with an unreferenced newer index: %d, %v", kept, err)
	}
	for _, entry := range listLegacy(extension)[:4] {
		if entry.Status == StatusActive {
			t.Fatalf("after the attack: %+v", entry)
		}
	}
	// A headless blob never raises the floor, even from 0 with newer indexes inside.
	if kept, _ := extension.ImportWithFloor(attack, 0); kept != 0 {
		t.Fatalf("a headless blob raised the floor to %d", kept)
	}
	// The newest head with an older package it still lists is admitted (the documented limit); a withdrawn one is not
	// (TestImportHeadListing).
	// A forged head is refused.
	parsed.Head = &exportIndex{Index: index, Sig: append([]byte(nil), sig[:len(sig)-2]...)}
	forged, _ := json.Marshal(parsed)
	if _, err := extension.ImportWithFloor(forged, 0); !errors.Is(err, ErrSignature) {
		t.Fatalf("a forged head: %v", err)
	}
}

func TestImportHeadListing(t *testing.T) {
	resetConsumers(t)
	pub, app := fourModules(t, false)
	old, _ := app.Export()
	// The owner withdraws throttle v2: the next index no longer lists it. The app keeps it active.
	delete(pub.packages, packageName(Throttle, 2))
	index, sig := pub.publish()
	if _, err := app.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	current, err := app.Export()
	if err != nil {
		t.Fatal(err)
	}
	extension, _ := Open(Options{Keys: pub.keys()})
	floor, err := extension.ImportWithFloor(current, 0)
	if err == nil || floor != 2 {
		t.Fatalf("withdrawn version: floor %d, %v", floor, err)
	}
	// The app says so too: still active (it was activated while listed), with a notice and a reason.
	if entry := listLegacy(app)[3]; entry.Status != StatusActive || entry.Reason != ErrNotInIndex.Code || entry.Notice == "" {
		t.Fatalf("the app's entry for a withdrawn version: %+v", entry)
	}
	if entry := listLegacy(app)[0]; entry.Reason != "" {
		t.Fatalf("a listed version has a reason: %+v", entry)
	}
	list := listLegacy(extension)
	if list[3].Status != StatusFallback || list[3].Reason != ErrNotInIndex.Code || list[0].Status != StatusActive {
		t.Fatalf("after a withdrawn version: %+v / %+v", list[3], list[0])
	}
	// Splicing the current head into the old blob does not bring the withdrawn version back.
	var spliced, cur exportBlob
	_ = json.Unmarshal(old, &spliced)
	_ = json.Unmarshal(current, &cur)
	spliced.Head = cur.Head
	data, _ := json.Marshal(spliced)
	if _, err := extension.ImportWithFloor(data, floor); err == nil || listLegacy(extension)[3].Status == StatusActive {
		t.Fatal("a spliced blob brought back a withdrawn version")
	}
	// A head that does not verify, in a blob without packages: built-ins, no error, floor unchanged, head forgotten.
	bad := exportBlob{V: 1, Indexes: []exportIndex{}, Packages: []exportModule{}, Head: &exportIndex{Index: index, Sig: []byte("x")}}
	data, _ = json.Marshal(bad)
	if kept, err := extension.ImportWithFloor(data, floor); err != nil || kept != floor || extension.head != nil {
		t.Fatalf("unusable head without packages: %d, %v", kept, err)
	}
	// A refused blob does not leave its head behind.
	if _, err := extension.ImportWithFloor(old, 5); !errors.Is(err, ErrRollback) || extension.head != nil {
		t.Fatalf("refused blob: %v, head kept %v", err, extension.head != nil)
	}
}

func TestExportNeedsItsHead(t *testing.T) {
	_, app := fourModules(t, false)
	if err := os.Remove(app.path(sigFileName(app.st.Seq))); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Export(); !errors.Is(err, ErrStorage) {
		t.Fatalf("export without its head: %v", err)
	}
}

func TestAppCasesRunOnceAtActivation(t *testing.T) {
	window := &WindowCase{Sent: 10000, Lost: 300, Received: 10000, SRTTMs: 40, MinRTTMs: 38}
	calls := 0
	def := definitions[Throttle]
	run := def.run
	def.run = func(payload any, c Case) CaseResult {
		if c.Name == "重的用例" {
			calls++
		}
		return run(payload, c)
	}
	t.Cleanup(func() { def.run = run })
	pub := newPublisher(t)
	pub.add(Throttle, 2, throttleFiles(t, nil), []Case{{Name: "重的用例", Input: "3%", Required: true, Expect: expectLoss, Window: window, Site: CaseSiteApp}})
	index, sig := pub.publish()
	r := openRegistry(t, pub)
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(Throttle, 2, pub.packages[packageName(Throttle, 2)]); err != nil {
		t.Fatal(err)
	}
	if err := r.Activate(Throttle, 2); err != nil {
		t.Fatal(err)
	}
	// The activation's comparison runs it once on each version.
	if calls != 2 {
		t.Fatalf("activation ran the app case %d times", calls)
	}
	again := reopen(t, r, false)
	if calls != 2 || listLegacy(again)[3].Status != StatusActive {
		t.Fatalf("a restart ran the app case again (%d)", calls)
	}
}

func TestThrottleClassifier(t *testing.T) {
	model := repoFile(t, "core/pathclass/testdata/u3-candidate.cvnn")
	files := throttleFiles(t, nil)
	files["classifier.cvnn"] = model
	p, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2}, files, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Manifest.Proofs) != 1 || p.Manifest.Proofs[0].Claim != classifierProof {
		t.Fatalf("proofs %+v", p.Manifest.Proofs)
	}
	if err := ValidatePackage(p); err != nil {
		t.Fatal(err)
	}
	payload, err := loadThrottle(files)
	if err != nil || payload.(wg.ThrottleParams).Classifier == nil {
		t.Fatalf("classifier not carried: %v", err)
	}
	// A model for another site, or damaged, is refused.
	bad := append([]byte(nil), model...)
	bad[5] = 1 // the shaper selector's site
	files["classifier.cvnn"] = bad
	if _, err := NewPackage(Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: 2}, files, nil); err == nil {
		t.Fatal("a model for another site was packed")
	}
}

// An unreadable last index is not a withdrawal: the notice says so and the reason is the storage refusal.
func TestListUnreadableIndexIsNotWithdrawal(t *testing.T) {
	// The signature, or the index itself: neither is a withdrawal, and the notice promises no time of recovery
	// (a missing index is not rewritten by a check of the same sequence number).
	for name, file := range map[string]func(uint64) string{"signature": sigFileName, "index": indexFileName} {
		t.Run(name, func(t *testing.T) {
			_, app := fourModules(t, false)
			if err := os.Remove(app.path(file(app.st.Seq))); err != nil {
				t.Fatal(err)
			}
			entry := listLegacy(app)[3]
			if entry.Status != StatusActive || entry.Reason == ErrNotInIndex.Code || entry.Reason == "" ||
				entry.Notice != "无法读取已接受的更新索引，更新索引恢复前无法确认这个版本" {
				t.Fatalf("%+v", entry)
			}
		})
	}
}
