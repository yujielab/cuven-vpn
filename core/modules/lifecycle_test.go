package modules

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/capture"
	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/wg"
)

const (
	testResolver = "doh.example-dns.net"
	testTracker  = "metrics-collector.net"
)

// fourModules publishes a version 2 of every module and returns a registry with all four activated.
func fourModules(t *testing.T, publish bool) (*publisher, *Registry) {
	t.Helper()
	pub := newPublisher(t)
	pub.add(Shaper, 2, shaperFiles(t, 0.75), nil)
	pub.add(DomainRisk, 2, domainRiskFiles(t, testTracker), []Case{{Name: "银行域名标为跟踪", Input: testTracker, Expect: "tracker", Required: true}})
	pub.add(ExemptionGuard, 2, guardFiles(t, func(l *names.Lists) { l.Resolvers = append(l.Resolvers, testResolver) }),
		[]Case{{Name: "新增的 DoH 不能例外", Input: testResolver, Expect: "resolverHost", Required: true}})
	pub.add(Throttle, 2, throttleFiles(t, func(p *wg.ThrottleParams) { p.TrialGain = 2 }), nil)
	r, err := Open(Options{Dir: t.TempDir(), Keys: pub.keys(), Now: func() time.Time { return testNow }, Publish: publish})
	if err != nil {
		t.Fatal(err)
	}
	index, sig := pub.publish()
	if _, err := r.CheckIndex(index, sig); err != nil {
		t.Fatal(err)
	}
	for _, id := range legacyFour {
		if err := r.Stage(id, 2, pub.packages[packageName(id, 2)]); err != nil {
			t.Fatalf("stage %s: %v", id, err)
		}
		if err := r.Activate(id, 2); err != nil {
			t.Fatalf("activate %s: %v", id, err)
		}
	}
	return pub, r
}

// legacyFour are the four modules before Cuven Sulfur, which fourModules activates.
var legacyFour = []string{Shaper, DomainRisk, ExemptionGuard, Throttle}

func trackerFlagged() bool {
	out := clean.Run(clean.Input{Observations: []capture.Observation{
		{Name: "api." + testTracker, Count: 5, First: 1, Last: 40, Seconds: 10, Sources: capture.SourceDNS},
	}})
	for _, c := range out.Candidates {
		for _, f := range c.Risks {
			if f.Code == "tracker" {
				return true
			}
		}
	}
	return false
}

func checkConsumers(t *testing.T, active bool) {
	t.Helper()
	if got := names.Check(testResolver, true, nil) == names.ResolverHost; got != active {
		t.Errorf("exemption-guard in effect: %v, want %v", got, active)
	}
	if got := trackerFlagged(); got != active {
		t.Errorf("domain-risk in effect: %v, want %v", got, active)
	}
	if got := wg.CurrentThrottleParams().TrialGain == 2; got != active {
		t.Errorf("throttle in effect: %v, want %v", got, active)
	}
	inUse, err := shaping.ModelInUse()
	if err != nil {
		t.Fatal(err)
	}
	builtin, _ := shaping.DefaultModel()
	if got := !reflect.DeepEqual(inUse, builtin); got != active {
		t.Errorf("shaper in effect: %v, want %v", got, active)
	}
}

func TestPublishReachesConsumers(t *testing.T) {
	resetConsumers(t)
	checkConsumers(t, false)
	_, r := fourModules(t, true)
	checkConsumers(t, true)
	if _, err := shaping.NewNeural(); err != nil {
		t.Fatalf("NewNeural with the module model: %v", err)
	}
	for _, id := range moduleOrder {
		if err := r.Rollback(id); err != nil {
			t.Fatal(err)
		}
	}
	checkConsumers(t, false)
	// A registry that does not publish leaves the consumers alone.
	_, quiet := fourModules(t, false)
	checkConsumers(t, false)
	_ = quiet
}

func TestExportImport(t *testing.T) {
	resetConsumers(t)
	pub, app := fourModules(t, false)
	blob, err := app.Export()
	if err != nil {
		t.Fatal(err)
	}
	// The extension's registry: a fresh one with nothing on disk.
	extension, err := Open(Options{Keys: pub.keys(), Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := extension.Import(blob); err != nil {
		t.Fatalf("import: %v", err)
	}
	want := map[string]string{Shaper: StatusActive, DomainRisk: StatusBuiltin, ExemptionGuard: StatusActive, Throttle: StatusActive}
	for _, entry := range listLegacy(extension)[:4] {
		if entry.Status != want[entry.ID] || (entry.Status == StatusActive) != (entry.ActiveVersion == 2) {
			t.Fatalf("imported %+v", entry)
		}
	}
	if names.Check(testResolver, true, nil) != names.ResolverHost || wg.CurrentThrottleParams().TrialGain != 2 {
		t.Fatal("the imported modules are not in effect")
	}
	// The extension can export again what it imported, byte for byte.
	again, err := extension.Export()
	if err != nil || !bytes.Equal(again, blob) {
		t.Fatalf("re-export differs: %v", err)
	}

	// A changed package falls back to built-in, with a notice; the others stay.
	var parsed exportBlob
	if err := json.Unmarshal(blob, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Packages) != 3 || len(parsed.Indexes) != 1 {
		t.Fatalf("blob holds %d packages and %d indexes", len(parsed.Packages), len(parsed.Indexes))
	}
	for i, p := range parsed.Packages {
		if bytes.Contains(p.Data, []byte(`"id": "throttle"`)) {
			parsed.Packages[i].Data = bytes.Replace(p.Data, []byte(`"version": 2`), []byte(`"version": 2 `), 1)
		}
	}
	tampered, _ := json.Marshal(parsed)
	err = extension.Import(tampered)
	if err == nil || !strings.Contains(err.Error(), "限速检测参数") {
		t.Fatalf("import of a changed package: %v", err)
	}
	list := listLegacy(extension)
	if list[3].Status != StatusFallback || list[3].ActiveVersion != builtinOf(Throttle) || list[3].Notice == "" || list[0].Status != StatusActive {
		t.Fatalf("after a changed package: %+v / %+v", list[3], list[0])
	}
	if list[3].Reason != ErrHash.Code || list[0].Reason != "" {
		t.Fatalf("reasons after a changed package: %q / %q", list[3].Reason, list[0].Reason)
	}
	if wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatal("a refused throttle module is in effect")
	}

	// A registry that trusts other keys refuses everything.
	stranger, _ := Open(Options{Keys: newPublisher(t).keys()})
	if err := stranger.Import(blob); err == nil {
		t.Fatal("an untrusted blob was imported")
	}
	for _, entry := range listLegacy(stranger)[:4] {
		if entry.Status == StatusActive {
			t.Fatalf("untrusted import: %+v", entry)
		}
	}
	// Garbage, oversized and empty blobs leave built-ins everywhere.
	for name, data := range map[string][]byte{
		"garbage":   []byte("nope"),
		"oversized": make([]byte, MaxExportSize+1),
		"bad index": []byte(`{"v":1,"indexes":[],"packages":[{"index":3,"data":""}]}`),
	} {
		if err := extension.Import(data); err == nil {
			t.Errorf("%s blob: no error", name)
		}
		for _, entry := range listLegacy(extension)[:4] {
			if entry.Status == StatusActive {
				t.Fatalf("%s blob left %+v active", name, entry)
			}
		}
	}
	if err := extension.Import(nil); err != nil {
		t.Fatal(err)
	}
	checkConsumers(t, false)
	// An empty export is a valid blob of built-ins.
	_, fresh := fourModules(t, false)
	for _, id := range moduleOrder {
		_ = fresh.Rollback(id)
	}
	empty, err := fresh.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := extension.Import(empty); err != nil {
		t.Fatalf("an empty export: %v", err)
	}
}

func TestFallbackOnCorruptedActiveModule(t *testing.T) {
	resetConsumers(t)
	_, r := fourModules(t, false)
	// Corrupt the stored guard package and the throttle package's index signature file.
	guardPath := filepath.Join(r.dir, packageFileName(ExemptionGuard, 2))
	data, err := os.ReadFile(guardPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guardPath, bytes.Replace(data, []byte(`"version": 2`), []byte(`"version": 2 `), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened := reopen(t, r, true)
	list := listLegacy(reopened)
	if list[2].Status != StatusFallback || list[2].ActiveVersion != builtinOf(ExemptionGuard) || !strings.Contains(list[2].Notice, "v2") {
		t.Fatalf("corrupted guard: %+v", list[2])
	}
	if list[0].Status != StatusActive || list[3].Status != StatusActive {
		t.Fatalf("intact modules: %+v %+v", list[0], list[3])
	}
	if list[2].Reason != ErrHash.Code || list[0].Reason != "" || list[3].Reason != "" {
		t.Fatalf("reasons: %q, intact %q %q", list[2].Reason, list[0].Reason, list[3].Reason)
	}
	if names.Check(testResolver, true, nil) != names.OK {
		t.Fatal("the corrupted guard is in effect")
	}
	if e := reopened.History()[0]; e.Kind != EventFallback || e.ID != ExemptionGuard || e.From != 2 || e.To != builtinOf(ExemptionGuard) {
		t.Fatalf("fallback event %+v", e)
	}
	// The next start reports built-in without repeating the event.
	events := len(reopened.History())
	third := reopen(t, reopened, false)
	if entry := listLegacy(third)[2]; entry.Status != StatusBuiltin || entry.Notice != "" || len(third.History()) != events {
		t.Fatalf("after another restart: %+v, %d events", entry, len(third.History()))
	}

	// A signature file changed on disk is refused the same way.
	_, r = fourModules(t, false)
	if err := os.WriteFile(filepath.Join(r.dir, sigFileName(r.st.Seq)), []byte(`{"v":1,"key":"0000000000000000","sig":"`+strings.Repeat("A", 86)+`=="}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, entry := range listLegacy(reopen(t, r, false))[:4] {
		if entry.Status != StatusFallback {
			t.Fatalf("with a changed signature: %+v", entry)
		}
	}
	// A corrupt state file resets to built-ins and says so.
	_, r = fourModules(t, false)
	if err := os.WriteFile(filepath.Join(r.dir, stateFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken, err := Open(Options{Dir: r.dir, Keys: r.keys})
	if !errors.Is(err, ErrStorage) || broken == nil {
		t.Fatalf("corrupt state: %v", err)
	}
	for _, entry := range listLegacy(broken)[:4] {
		if entry.Status != StatusBuiltin {
			t.Fatalf("with a corrupt state: %+v", entry)
		}
	}
}

func TestListJSON(t *testing.T) {
	r, err := Open(Options{})
	if err != nil {
		t.Fatal(err)
	}
	list := r.List()
	if len(list) != len(moduleOrder)+len(fixedComponents) {
		t.Fatalf("%d entries", len(list))
	}
	encoded, _ := json.Marshal(list)
	var decoded []map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	keys := []string{"id", "title", "kind", "group", "notes", "builtinVersion", "activeVersion", "stagedVersions", "status", "notice"}
	for i, entry := range decoded {
		for _, key := range keys {
			if _, ok := entry[key]; !ok {
				t.Fatalf("entry %d lacks %q: %v", i, key, entry)
			}
		}
		if entry["stagedVersions"] == nil {
			t.Fatalf("entry %d has null stagedVersions", i)
		}
		if i < len(moduleOrder) {
			if entry["status"] != StatusBuiltin || entry["activeVersion"] != 1.0 || entry["group"] != GroupModules {
				t.Fatalf("module entry %v", entry)
			}
			_, hasParams := entry["params"]
			if hasParams != (entry["id"] == Throttle) {
				t.Fatalf("params on %v", entry["id"])
			}
		} else if entry["kind"] != KindFixed || entry["activeVersion"] != 0.0 || entry["group"] == GroupModules {
			t.Fatalf("fixed entry %v", entry)
		}
	}
	kinds := map[string]string{}
	var params []Param
	for _, e := range list {
		kinds[e.ID] = e.Kind
		if e.ID == Throttle {
			params = e.Params
		}
	}
	if kinds[Shaper] != KindModel || kinds[DomainRisk] != KindModel || kinds[ExemptionGuard] != KindRuleset || kinds[Throttle] != KindParams {
		t.Fatalf("kinds %v", kinds)
	}
	if len(params) != 9 {
		t.Fatalf("throttle params %+v", params)
	}
	for _, p := range params {
		if p.Value < p.Min || p.Value > p.Max || p.Title == "" || p.Unit == "" {
			t.Fatalf("throttle param %+v", p)
		}
	}
	if params[0].Key != "suspectLoss" || params[0].Value != 2 || params[0].Unit != "%" {
		t.Fatalf("suspect loss %+v", params[0])
	}
	// An in-memory registry evaluates the built-ins and refuses what needs a directory.
	if cmp, err := r.Evaluate(Shaper, builtinOf(Shaper)); err != nil || cmp.Live.Passed != cmp.Live.Total {
		t.Fatalf("built-in shaper evaluation: %+v %v", cmp, err)
	}
	if err := r.Stage(Throttle, 2, nil); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("stage without a directory: %v", err)
	}
	if _, err := r.Evaluate("nope", 1); !errors.Is(err, ErrUnknownModule) {
		t.Fatalf("unknown module: %v", err)
	}
}
