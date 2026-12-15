package modules

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/wg"
)

func TestCheckIndexRollbackAndExpiry(t *testing.T) {
	pub := newPublisher(t)
	pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2 }), nil)
	r := openRegistry(t, pub)

	first, firstSig := pub.publish()
	check, err := r.CheckIndex(first, firstSig)
	if err != nil {
		t.Fatal(err)
	}
	if check.Seq != 1 || len(check.Available) != 1 || !check.Available[0].Newer || check.Available[0].Version != 2 {
		t.Fatalf("check %+v", check)
	}
	// The same index again is fine.
	if _, err := r.CheckIndex(first, firstSig); err != nil {
		t.Fatalf("the same index again: %v", err)
	}
	second, secondSig := pub.publish()
	if _, err := r.CheckIndex(second, secondSig); err != nil {
		t.Fatal(err)
	}
	// Rollback to seq 1, and a different index under the accepted seq.
	if _, err := r.CheckIndex(first, firstSig); !errors.Is(err, ErrRollback) {
		t.Fatalf("seq rollback: %v", err)
	}
	pub.add(Throttle, 3, throttleFiles(t, nil), nil)
	sameSeq, sameSeqSig := pub.publishAt(2, testNow.Add(-time.Hour), testNow.AddDate(1, 0, 0))
	if _, err := r.CheckIndex(sameSeq, sameSeqSig); !errors.Is(err, ErrRollback) {
		t.Fatalf("same seq, different bytes: %v", err)
	}
	// Expired, unknown key, tampered, oversized.
	expired, expiredSig := pub.publishAt(10, testNow.AddDate(-1, 0, 0), testNow.Add(-time.Second))
	if _, err := r.CheckIndex(expired, expiredSig); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	stranger := newPublisher(t)
	stranger.seq = 20
	strange, strangeSig := stranger.publish()
	if _, err := r.CheckIndex(strange, strangeSig); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := r.CheckIndex(bytes.Replace(second, []byte(`"seq": 2`), []byte(`"seq": 30`), 1), secondSig); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := r.CheckIndex(make([]byte, MaxIndexSize+1), secondSig); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized: %v", err)
	}
	// The accepted seq survives a restart.
	if again := reopen(t, r, false); again.st.Seq != 2 {
		t.Fatalf("seq after restart %d", again.st.Seq)
	} else if _, err := again.CheckIndex(first, firstSig); !errors.Is(err, ErrRollback) {
		t.Fatalf("seq rollback after restart: %v", err)
	}
	// Without a directory there is nothing to keep the seq in.
	memory, _ := Open(Options{Keys: pub.keys(), Now: func() time.Time { return testNow }})
	if _, err := memory.CheckIndex(second, secondSig); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("in-memory registry: %v", err)
	}
}

func TestStageVerification(t *testing.T) {
	pub := newPublisher(t)
	good := pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2 }), nil)
	r := openRegistry(t, pub)
	if err := r.Stage(Throttle, 2, good); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("stage before any index: %v", err)
	}
	index, sig := pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	// The hash and size must match the signed entry.
	other := throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2.5 })
	otherPub := newPublisher(t)
	different := otherPub.add(Throttle, 2, other, nil)
	if err := r.Stage(Throttle, 2, different); !errors.Is(err, ErrHash) {
		t.Fatalf("sha mismatch: %v", err)
	}
	if err := r.Stage(Throttle, 2, append(append([]byte(nil), good...), ' ')); !errors.Is(err, ErrHash) {
		t.Fatalf("size mismatch: %v", err)
	}
	if err := r.Stage(Throttle, 2, make([]byte, MaxPackageSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized package: %v", err)
	}
	if err := r.Stage(Throttle, 3, good); !errors.Is(err, ErrNotInIndex) {
		t.Fatalf("version not in the index: %v", err)
	}
	if err := r.Stage(Shaper, 2, good); !errors.Is(err, ErrNotInIndex) && !errors.Is(err, ErrFormat) {
		t.Fatalf("another module's package: %v", err)
	}
	if err := r.Stage(Throttle, builtinOf(Throttle), good); !errors.Is(err, ErrBuiltin) {
		t.Fatalf("built-in version: %v", err)
	}
	if err := r.Stage("nope", 2, good); !errors.Is(err, ErrUnknownModule) {
		t.Fatalf("unknown module: %v", err)
	}
	if list := listLegacy(r); len(list[3].StagedVersions) != 0 {
		t.Fatalf("a refused package was staged: %+v", list[3])
	}
	if err := r.Stage(Throttle, 2, good); err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(Throttle, 2, good); err != nil {
		t.Fatalf("staging twice: %v", err)
	}
	entry := listLegacy(r)[3]
	if entry.ID != Throttle || !slices.Equal(entry.StagedVersions, []int64{2}) || entry.Status != StatusBuiltin {
		t.Fatalf("list entry %+v", entry)
	}
	kinds := []string{}
	for _, e := range r.History() {
		kinds = append(kinds, e.Kind)
	}
	// Newest first: one staged event (staging twice adds none) after the refusals of checked bytes.
	if kinds[0] != EventStaged || slices.Index(kinds[1:], EventStaged) >= 0 || !slices.Contains(kinds, EventRefused) {
		t.Fatalf("history kinds %v", kinds)
	}
	// An index that expired since it was accepted stages nothing new.
	fresh := openRegistry(t, pub)
	if _, err := fresh.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	fresh.now = func() time.Time { return testNow.AddDate(2, 0, 0) }
	if err := fresh.Stage(Throttle, 2, good); !errors.Is(err, ErrExpired) {
		t.Fatalf("staging from an expired index: %v", err)
	}
}

func mustModel(t *testing.T) *shaping.Model {
	t.Helper()
	m, err := shaping.DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBoundsValidators(t *testing.T) {
	// throttle: every range is enforced in both directions.
	cases := map[string]func(*wg.ThrottleParams){
		"loss 0.9 %":         func(p *wg.ThrottleParams) { p.SuspectLoss = 0.009 },
		"loss 11 %":          func(p *wg.ThrottleParams) { p.SuspectLoss = 0.11 },
		"window 4 s":         func(p *wg.ThrottleParams) { p.Window = 4 * time.Second },
		"window 31 s":        func(p *wg.ThrottleParams) { p.Window = 31 * time.Second },
		"dwell 29 s":         func(p *wg.ThrottleParams) { p.Dwell = 29 * time.Second },
		"dwell 601 s":        func(p *wg.ThrottleParams) { p.Dwell = 601 * time.Second },
		"trial 9 s":          func(p *wg.ThrottleParams) { p.Trial = 9 * time.Second },
		"trial 61 s":         func(p *wg.ThrottleParams) { p.Trial = 61 * time.Second },
		"gain 1.1":           func(p *wg.ThrottleParams) { p.TrialGain = 1.1 },
		"gain 3.1":           func(p *wg.ThrottleParams) { p.TrialGain = 3.1 },
		"base 59 s":          func(p *wg.ThrottleParams) { p.VerdictBase = 59 * time.Second },
		"base 31 min":        func(p *wg.ThrottleParams) { p.VerdictBase = 31 * time.Minute },
		"max 9 min":          func(p *wg.ThrottleParams) { p.VerdictMax = 9 * time.Minute; p.VerdictBase = time.Minute },
		"max 12 h 1 s":       func(p *wg.ThrottleParams) { p.VerdictMax = 12*time.Hour + time.Second },
		"max below base":     func(p *wg.ThrottleParams) { p.VerdictBase = 30 * time.Minute; p.VerdictMax = 20 * time.Minute },
		"99 packets":         func(p *wg.ThrottleParams) { p.MinPackets = 99 },
		"5001 packets":       func(p *wg.ThrottleParams) { p.MinPackets = 5001 },
		"shaped delay 49 ms": func(p *wg.ThrottleParams) { p.ShapedDelay = 49 * time.Millisecond },
		"shaped delay 501":   func(p *wg.ThrottleParams) { p.ShapedDelay = 501 * time.Millisecond },
	}
	def := definitions[Throttle]
	for name, mutate := range cases {
		if _, err := def.load(throttleFiles(t, mutate)); !errors.Is(err, ErrBounds) {
			t.Errorf("throttle %s: %v", name, err)
		}
	}
	edges := throttleFiles(t, func(p *wg.ThrottleParams) {
		*p = wg.ThrottleParams{SuspectLoss: 0.01, Window: 30 * time.Second, Dwell: 30 * time.Second, Trial: 60 * time.Second,
			TrialGain: 3, VerdictBase: 10 * time.Minute, VerdictMax: 12 * time.Hour, MinPackets: 100, ShapedDelay: 500 * time.Millisecond}
	})
	if payload, err := def.load(edges); err != nil || payload.(wg.ThrottleParams).VerdictMax != 12*time.Hour {
		t.Fatalf("throttle at its range ends: %v", err)
	}
	for name, raw := range map[string]string{
		"missing field": `{"suspectLoss":0.02,"windowSeconds":10,"dwellSeconds":60,"trialSeconds":15,"trialGain":1.5,"verdictBaseSeconds":300,"verdictMaxSeconds":7200,"minPackets":300}`,
		"unknown field": `{"suspectLoss":0.02,"windowSeconds":10,"dwellSeconds":60,"trialSeconds":15,"trialGain":1.5,"verdictBaseSeconds":300,"verdictMaxSeconds":7200,"minPackets":300,"shapedDelayMs":100,"x":1}`,
		"negative":      `{"suspectLoss":0.02,"windowSeconds":-10,"dwellSeconds":60,"trialSeconds":15,"trialGain":1.5,"verdictBaseSeconds":300,"verdictMaxSeconds":7200,"minPackets":300,"shapedDelayMs":100}`,
		"not JSON":      `nope`,
	} {
		if _, err := def.load(map[string][]byte{"params.json": []byte(raw)}); err == nil {
			t.Errorf("throttle %s: accepted", name)
		}
	}

	// exemption-guard: additions are fine, removals are refused.
	guard := definitions[ExemptionGuard]
	added := guardFiles(t, func(l *names.Lists) { l.Resolvers = append(l.Resolvers, "doh.example-dns.net") })
	if payload, err := guard.load(added); err != nil || payload.(*names.Guard).Check("doh.example-dns.net", true, nil) != names.ResolverHost {
		t.Fatalf("a superset was refused: %v", err)
	}
	for _, file := range names.ListFiles {
		removed := guardFiles(t, func(l *names.Lists) {
			entries := l.Entries(file)
			if len(entries) == 0 {
				t.Fatalf("built-in %s is empty", file)
			}
			switch file {
			case "special.txt":
				l.Special = l.Special[1:]
			case "resolvers.txt":
				l.Resolvers = l.Resolvers[1:]
			case "stun.txt":
				l.STUN = l.STUN[1:]
			case "ipecho.txt":
				l.IPEcho = l.IPEcho[1:]
			case "tenants.txt":
				l.Tenants = l.Tenants[1:]
			case "pathtenants.txt":
				l.PathTenants = l.PathTenants[1:]
			case "wildcardip.txt":
				l.WildcardIP = l.WildcardIP[1:]
			}
		})
		if _, err := guard.load(removed); !errors.Is(err, ErrBounds) {
			t.Errorf("removing from %s: %v", file, err)
		}
	}
	invalid := guardFiles(t, nil)
	invalid["stun.txt"] = append(invalid["stun.txt"], "bad_entry.example.com\n"...)
	if _, err := guard.load(invalid); !errors.Is(err, ErrFormat) {
		t.Fatalf("an invalid entry: %v", err)
	}

	// domain-risk: must load.
	risk := definitions[DomainRisk]
	if _, err := risk.load(domainRiskFiles(t, "")); err != nil {
		t.Fatalf("the built-in domain-risk files: %v", err)
	}
	corrupt := domainRiskFiles(t, "")
	corrupt["model.bin"] = corrupt["model.bin"][:1000]
	if _, err := risk.load(corrupt); !errors.Is(err, ErrFormat) {
		t.Fatalf("a truncated model: %v", err)
	}
	badList := domainRiskFiles(t, "Not A Domain")
	if _, err := risk.load(badList); !errors.Is(err, ErrFormat) {
		t.Fatalf("an invalid list entry: %v", err)
	}

	// shaper: must load, stay in bounds and be deterministic.
	shaper := definitions[Shaper]
	if _, err := shaper.load(shaperFiles(t, 0.5)); err != nil {
		t.Fatalf("a valid model: %v", err)
	}
	for name, data := range map[string]string{
		"not JSON":       "nope",
		"wrong format":   `{"format":"other","version":1,"bins":[1452],"layers":[]}`,
		"trailing bytes": string(shaperFiles(t, 0)["model.json"]) + "{}",
	} {
		if _, err := shaper.load(map[string][]byte{"model.json": []byte(data)}); err == nil {
			t.Errorf("shaper %s: accepted", name)
		}
	}
	if err := checkShaperBounds(mustModel(t)); err != nil {
		t.Fatalf("the built-in model fails its bounds: %v", err)
	}
}

func TestPackageChecks(t *testing.T) {
	files := throttleFiles(t, nil)
	manifest := Manifest{ID: Throttle, Version: 2, Title: "限速检测参数", Kind: KindParams, Bounds: BoundsVersion}
	if _, err := NewPackage(manifest, files, nil); err != nil {
		t.Fatal(err)
	}
	window := &WindowCase{Sent: 1000, Received: 1000, SRTTMs: 40, MinRTTMs: 40}
	for name, test := range map[string]struct {
		manifest Manifest
		files    map[string][]byte
		cases    []Case
	}{
		"wrong kind":        {Manifest{ID: Throttle, Version: 2, Kind: KindModel, Bounds: 1}, files, nil},
		"future bounds":     {Manifest{ID: Throttle, Version: 2, Kind: KindParams, Bounds: BoundsVersion + 1}, files, nil},
		"unknown module":    {Manifest{ID: "other", Version: 2, Kind: KindParams, Bounds: 1}, files, nil},
		"extra file":        {manifest, map[string][]byte{"params.json": files["params.json"], "x.txt": nil}, nil},
		"missing file":      {manifest, map[string][]byte{"other.json": files["params.json"]}, nil},
		"case without data": {manifest, files, []Case{{Name: "a", Expect: expectClean}}},
		"unknown expect":    {manifest, files, []Case{{Name: "a", Expect: "maybe", Window: window}}},
		"duplicate case":    {manifest, files, []Case{{Name: "a", Expect: expectClean, Window: window}, {Name: "a", Expect: expectClean, Window: window}}},
		"lost > sent":       {manifest, files, []Case{{Name: "a", Expect: expectClean, Window: &WindowCase{Sent: 1, Lost: 2}}}},
		"unnamed case":      {manifest, files, []Case{{Expect: expectClean, Window: window}}},
	} {
		if _, err := NewPackage(test.manifest, test.files, test.cases); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	shaperManifest := Manifest{ID: Shaper, Version: 2, Kind: KindModel, Bounds: 1}
	for name, trace := range map[string]Case{
		"too short":       {Name: "a", Expect: expectBounds, Trace: &TraceCase{Envelopes: 10}},
		"too long":        {Name: "a", Expect: expectBounds, Trace: &TraceCase{Envelopes: maxTraceEnvelopes + 1}},
		"overhead 0":      {Name: "a", Expect: expectOverhead, Trace: &TraceCase{Envelopes: 1000}},
		"padding 2":       {Name: "a", Expect: expectPadding, Trace: &TraceCase{Envelopes: 1000, Limit: 2}},
		"limit on bounds": {Name: "a", Expect: expectBounds, Trace: &TraceCase{Envelopes: 1000, Limit: 0.5}},
	} {
		if _, err := NewPackage(shaperManifest, shaperFiles(t, 0), []Case{trace}); err == nil {
			t.Errorf("shaper case %s: accepted", name)
		}
	}
	for name, c := range map[string]Case{
		"not a domain":   {Name: "a", Input: "not a domain", Expect: expectDenied},
		"unknown expect": {Name: "a", Input: "dns.google", Expect: "ok"},
	} {
		if _, err := NewPackage(Manifest{ID: ExemptionGuard, Version: 2, Kind: KindRuleset, Bounds: 1}, guardFiles(t, nil), []Case{c}); err == nil {
			t.Errorf("guard case %s: accepted", name)
		}
	}
	// Strict decoding and size caps.
	pkg, _ := NewPackage(manifest, files, nil)
	data, _ := EncodePackage(pkg)
	for name, bad := range map[string][]byte{
		"unknown field": bytes.Replace(data, []byte(`"format"`), []byte(`"x": 1, "format"`), 1),
		"trailing data": append(append([]byte(nil), data...), "{}"...),
		"oversized":     append(append([]byte(nil), data...), bytes.Repeat([]byte(" "), MaxPackageSize)...),
		"file hash":     bytes.Replace(data, []byte(`"sha256": "`), []byte(`"sha256": "0`), 1),
	} {
		if _, err := ParsePackage(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParsePackage(append(append([]byte(nil), data...), bytes.Repeat([]byte(" "), MaxPackageSize)...)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized package: %v", err)
	}
	// The encoding is stable.
	again, _ := EncodePackage(pkg)
	if !bytes.Equal(data, again) {
		t.Fatal("EncodePackage is not deterministic")
	}
}

func TestEvaluateComparison(t *testing.T) {
	pub := newPublisher(t)
	// v2 lowers the suspect loss to 1.5 %: it fixes its own case, which the built-in fails, and keeps the
	// invariants. v3 raises it to 5 %: it regresses the built-in 3 % case, which is required.
	fixedCase := Case{Name: "1.5% 丢包判为可疑", Input: "上行丢包 1.5%", Expect: expectLoss,
		Window: &WindowCase{Sent: 10000, Lost: 150, Received: 10000, SRTTMs: 40, MinRTTMs: 38}}
	pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.SuspectLoss = 0.015 }), []Case{fixedCase})
	pub.add(Throttle, 3, throttleFiles(t, func(p *wg.ThrottleParams) { p.SuspectLoss = 0.05 }), nil)
	r := openRegistry(t, pub)
	index, sig := pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	for _, v := range []int64{2, 3} {
		if err := r.Stage(Throttle, v, pub.packages[packageName(Throttle, v)]); err != nil {
			t.Fatalf("stage v%d: %v", v, err)
		}
	}

	// The live version alone.
	live, err := r.Evaluate(Throttle, builtinOf(Throttle))
	if err != nil {
		t.Fatal(err)
	}
	if live.Candidate != nil || live.DeltaPoints != 0 || live.Live.Total != 3 || live.Live.Passed != 3 || live.Live.Label != "v1 · 使用中" ||
		len(live.Blocking) != 0 || live.Cases[0].Candidate != nil || live.Cases[0].Change != "" {
		t.Fatalf("live-only comparison %+v", live)
	}
	encoded, _ := json.Marshal(live)
	if strings.Contains(string(encoded), `"candidate"`) || !strings.Contains(string(encoded), `"blocking":[]`) {
		t.Fatalf("live-only JSON %s", encoded)
	}

	// Fixed.
	fixed, err := r.Evaluate(Throttle, 2)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Candidate == nil || fixed.Candidate.Label != "v2 · 候选" || fixed.Live.Total != 4 || fixed.Live.Passed != 3 ||
		fixed.Candidate.Passed != 4 || fixed.DeltaPoints != 25 || len(fixed.Blocking) != 0 {
		t.Fatalf("fixed comparison %+v %+v", fixed.Live, fixed.Candidate)
	}
	row := fixed.Cases[len(fixed.Cases)-1]
	if row.Name != fixedCase.Name || row.Change != ChangeFixed || row.Live.Pass || !row.Candidate.Pass || row.Required {
		t.Fatalf("fixed row %+v", row)
	}
	if fixed.Cases[0].Change != ChangeUnchangedPass || !fixed.Cases[0].Required {
		t.Fatalf("unchanged row %+v", fixed.Cases[0])
	}

	// Regressed and blocking.
	regressed, err := r.Evaluate(Throttle, 3)
	if err != nil {
		t.Fatal(err)
	}
	var regressedRow *CaseComparison
	for i := range regressed.Cases {
		if regressed.Cases[i].Change == ChangeRegressed {
			regressedRow = &regressed.Cases[i]
		}
	}
	if regressedRow == nil || regressedRow.Name != "3% 丢包判为可疑" || regressed.DeltaPoints != -33 ||
		!slices.Equal(regressed.Blocking, []string{"必需用例「3% 丢包判为可疑」未通过"}) {
		t.Fatalf("regressed comparison %+v", regressed)
	}
	if err := r.Activate(Throttle, 3); !errors.Is(err, ErrRequiredCase) || !strings.Contains(err.Error(), "3% 丢包判为可疑") {
		t.Fatalf("activating a blocked candidate: %v", err)
	}
	if r.History()[0].Kind != EventRefused || r.History()[0].To != 3 {
		t.Fatalf("history after a refusal %+v", r.History()[0])
	}
	if _, err := r.Evaluate(Throttle, 4); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("evaluating an unknown version: %v", err)
	}

	// Once v2 is live, its package's cases join every comparison, so v3 must also pass them.
	if err := r.Activate(Throttle, 2); err != nil {
		t.Fatal(err)
	}
	afterLive, err := r.Evaluate(Throttle, 3)
	if err != nil {
		t.Fatal(err)
	}
	if afterLive.Live.Version != 2 || afterLive.Live.Total != 4 || len(afterLive.Blocking) != 1 {
		t.Fatalf("comparison with v2 live %+v", afterLive)
	}
	// Scores are in [0, 1] and the domain-risk benign and random cases are graded.
	risk, err := r.Evaluate(DomainRisk, builtinOf(DomainRisk))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range risk.Cases {
		if c.Live.Score < 0 || c.Live.Score > 1 || !c.Live.Pass || c.Live.Output == "" {
			t.Fatalf("domain-risk case %+v", c)
		}
	}
	if risk.Live.AvgScore <= 0.9 || risk.Live.AvgScore > 1 {
		t.Fatalf("domain-risk average %v", risk.Live.AvgScore)
	}
}

func TestActivateRollbackHistory(t *testing.T) {
	pub := newPublisher(t)
	for v, gain := range map[int64]float64{2: 2, 3: 2.5} {
		pub.add(Throttle, v, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = gain }), nil)
	}
	r := openRegistry(t, pub)
	index, sig := pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := r.Activate(Throttle, 2); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("activating before staging: %v", err)
	}
	for _, v := range []int64{2, 3} {
		if err := r.Stage(Throttle, v, pub.packages[packageName(Throttle, v)]); err != nil {
			t.Fatal(err)
		}
	}
	at := func(minutes int) {
		r.now = func() time.Time { return testNow.Add(time.Duration(minutes) * time.Minute) }
	}
	at(1)
	if err := r.Activate(Throttle, 2); err != nil {
		t.Fatal(err)
	}
	entry := listLegacy(r)[3]
	if entry.Status != StatusActive || entry.ActiveVersion != 2 || !slices.Equal(entry.StagedVersions, []int64{3}) || entry.Params[4].Value != 2 {
		t.Fatalf("after activating v2: %+v", entry)
	}
	if err := r.Activate(Throttle, 2); err != nil {
		t.Fatalf("activating the active version again: %v", err)
	}
	at(2)
	if err := r.Activate(Throttle, 3); err != nil {
		t.Fatal(err)
	}
	// The state survives a restart.
	r = reopen(t, r, false)
	r.now = func() time.Time { return testNow.Add(3 * time.Minute) }
	if entry := listLegacy(r)[3]; entry.ActiveVersion != 3 || entry.Status != StatusActive || len(entry.StagedVersions) != 0 {
		t.Fatalf("after a restart: %+v", entry)
	}
	if err := r.Rollback(Throttle); err != nil {
		t.Fatal(err)
	}
	if entry := listLegacy(r)[3]; entry.ActiveVersion != 2 || entry.Status != StatusActive {
		t.Fatalf("after the first rollback: %+v", entry)
	}
	if _, err := os.Stat(filepath.Join(r.dir, packageFileName(Throttle, 3))); !os.IsNotExist(err) {
		t.Fatalf("the rolled-back package is still stored: %v", err)
	}
	if err := r.Rollback(Throttle); err != nil {
		t.Fatal(err)
	}
	if entry := listLegacy(r)[3]; entry.ActiveVersion != builtinOf(Throttle) || entry.Status != StatusBuiltin || entry.Params[4].Value != 1.5 {
		t.Fatalf("after the second rollback: %+v", entry)
	}
	if err := r.Rollback(Throttle); err != nil {
		t.Fatalf("rolling back the built-in version: %v", err)
	}
	stored, _ := filepath.Glob(filepath.Join(r.dir, "package-*"))
	if len(stored) != 0 {
		t.Fatalf("packages left after rolling back to built-in: %v", stored)
	}

	history := r.History()
	var got []string
	for _, e := range history {
		got = append(got, e.Kind+" "+string(rune('0'+e.From))+"→"+string(rune('0'+e.To)))
		if e.ID != Throttle || e.Title != "限速检测参数" || e.At.IsZero() {
			t.Fatalf("event %+v", e)
		}
	}
	want := []string{"rolledBack 2→1", "rolledBack 3→2", "activated 2→3", "activated 1→2", "staged 1→3", "staged 1→2"}
	if !slices.Equal(got, want) {
		t.Fatalf("history %v, want %v", got, want)
	}
	if !history[0].At.After(history[3].At) {
		t.Fatal("history is not newest first")
	}
	encoded, _ := json.Marshal(history[0])
	if !strings.HasPrefix(string(encoded), `{"id":"throttle","title":"限速检测参数","from":2,"to":1,"kind":"rolledBack","at":"2026-12-02T12:03:00Z"}`) {
		t.Fatalf("event JSON %s", encoded)
	}
}

// A version the owner withdraws by publishing a newer index without it is no longer offered or activated, even
// when it was downloaded while an older index listed it. The version in use stays in use.
func TestWithdrawnVersionIsNotActivated(t *testing.T) {
	pub := newPublisher(t)
	for v, gain := range map[int64]float64{2: 2, 3: 2.5} {
		pub.add(Throttle, v, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = gain }), nil)
	}
	r := openRegistry(t, pub)
	index, sig := pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	for _, v := range []int64{2, 3} {
		if err := r.Stage(Throttle, v, pub.packages[packageName(Throttle, v)]); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Activate(Throttle, 2); err != nil {
		t.Fatal(err)
	}
	// Seq 2 withdraws v3 and offers v4.
	delete(pub.packages, packageName(Throttle, 2))
	delete(pub.packages, packageName(Throttle, 3))
	pub.add(Throttle, 4, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 3 }), nil)
	index, sig = pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	entry := listLegacy(r)[3]
	if entry.Status != StatusActive || entry.ActiveVersion != 2 || len(entry.StagedVersions) != 0 {
		t.Fatalf("after the withdrawing index: %+v", entry)
	}
	if err := r.Activate(Throttle, 3); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("activating the withdrawn version: %v", err)
	}
	if err := r.Stage(Throttle, 3, pub.packages[packageName(Throttle, 3)]); err == nil {
		t.Fatal("staged the withdrawn version again")
	}
	if _, err := os.Stat(filepath.Join(r.dir, packageFileName(Throttle, 3))); !os.IsNotExist(err) {
		t.Fatalf("the withdrawn package is still stored: %v", err)
	}
	r = reopen(t, r, false)
	if entry := listLegacy(r)[3]; entry.Status != StatusActive || entry.ActiveVersion != 2 || len(entry.StagedVersions) != 0 {
		t.Fatalf("after a restart: %+v", entry)
	}
	// A version republished with another package is withdrawn too.
	if err := r.Stage(Throttle, 4, pub.packages[packageName(Throttle, 4)]); err != nil {
		t.Fatal(err)
	}
	pub.add(Throttle, 4, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2.75 }), nil)
	index, sig = pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if entry := listLegacy(r)[3]; len(entry.StagedVersions) != 0 {
		t.Fatalf("the republished version's old package is still staged: %+v", entry)
	}
}

// Activate checks the last accepted index itself, so a staged record that an older build kept after a withdrawing
// index is refused too.
func TestActivateNeedsTheLatestIndex(t *testing.T) {
	pub := newPublisher(t)
	pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2 }), nil)
	r := openRegistry(t, pub)
	index, sig := pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(Throttle, 2, pub.packages[packageName(Throttle, 2)]); err != nil {
		t.Fatal(err)
	}
	// Seq 2 without v2, stored the way an older build did: the staged record stays.
	delete(pub.packages, packageName(Throttle, 2))
	pub.add(Throttle, 3, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2.5 }), nil)
	index, sig = pub.publish()
	if writeFileAtomic(r.path(indexFileName(2)), index) != nil || writeFileAtomic(r.path(sigFileName(2)), sig) != nil {
		t.Fatal("cannot store the index")
	}
	r.st.Seq = 2
	if err := r.saveState(); err != nil {
		t.Fatal(err)
	}
	r = reopen(t, r, false)
	if err := r.Activate(Throttle, 2); !errors.Is(err, ErrNotInIndex) {
		t.Fatalf("activating a version the latest index does not list: %v", err)
	}
	if entry := listLegacy(r)[3]; entry.Status != StatusBuiltin || entry.ActiveVersion != builtinOf(Throttle) {
		t.Fatalf("after the refusal: %+v", entry)
	}
	if h := r.History(); len(h) == 0 || h[0].Kind != EventRefused || h[0].To != 2 {
		t.Fatalf("history %+v", h)
	}
	// A tampered latest index is refused as well.
	if writeFileAtomic(r.path(indexFileName(2)), append(bytes.Clone(index), ' ')) != nil {
		t.Fatal("cannot store the index")
	}
	if err := r.Activate(Throttle, 2); err == nil {
		t.Fatal("activated against a tampered index")
	}
}
