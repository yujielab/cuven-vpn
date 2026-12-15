package mobile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/modules"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/wg"
)

var modulesTestNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// useTestModules gives the process registry a test key and clock and restores everything afterwards.
func useTestModules(t *testing.T, keys []modules.TrustedKey, now time.Time) {
	t.Helper()
	restoreKeys, restoreNow := modulesKeys, modulesNow
	modulesKeys, modulesNow = keys, func() time.Time { return now }
	modulesMu.Lock()
	modulesRegistry = nil
	modulesMu.Unlock()
	t.Cleanup(func() {
		modulesKeys, modulesNow = restoreKeys, restoreNow
		modulesMu.Lock()
		modulesRegistry = nil
		modulesMu.Unlock()
		_ = shaping.UseModel(nil)
		clean.UseReference(nil)
		names.UseGuard(nil)
		wg.UseThrottle(nil)
	})
}

type testIndex struct {
	private  ed25519.PrivateKey
	key      modules.TrustedKey
	packages map[string][]byte
}

func newTestIndex(t *testing.T) *testIndex {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testIndex{private: private, key: modules.TrustedKey{ID: modules.KeyID(public), Public: public}, packages: map[string][]byte{}}
}

func (x *testIndex) add(t *testing.T, id, title, kind string, version int64, files map[string][]byte) []byte {
	t.Helper()
	p, err := modules.NewPackage(modules.Manifest{ID: id, Version: version, Title: title, Kind: kind, Notes: "测试", Bounds: 1}, files, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := modules.EncodePackage(p)
	if err != nil {
		t.Fatal(err)
	}
	x.packages[id] = data
	return data
}

func (x *testIndex) sign(t *testing.T, seq uint64) ([]byte, []byte) {
	t.Helper()
	idx := &modules.Index{V: modules.IndexVersion, Seq: seq, Issued: modulesTestNow.Add(-time.Hour), Expires: modulesTestNow.AddDate(1, 0, 0)}
	for id, data := range x.packages {
		entry, err := modules.EntryFor(data, "packages/"+id+".json")
		if err != nil {
			t.Fatal(err)
		}
		idx.Modules = append(idx.Modules, entry)
	}
	data, err := modules.EncodeIndex(idx)
	if err != nil {
		t.Fatal(err)
	}
	return data, modules.Sign(x.private, data)
}

func decode[T any](t *testing.T, text string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("decode %s: %v", text, err)
	}
	return v
}

func TestModulesSourceDefault(t *testing.T) {
	if got := ModulesSourceDefault(); got != "https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/" {
		t.Fatalf("ModulesSourceDefault() = %q", got)
	}
}

func TestModulesBeforeInit(t *testing.T) {
	useTestModules(t, nil, modulesTestNow)
	list := decode[[]map[string]any](t, ModulesList())
	if len(list) != 13 || list[0]["id"] != "shaper" || list[1]["id"] != "sulfur" || list[5]["kind"] != "fixed" {
		t.Fatalf("list before init %v", list)
	}
	if err := ModulesStage("throttle", 2, []byte("{}")); !errors.Is(err, modules.ErrNotInitialized) {
		t.Fatalf("stage before init: %v", err)
	}
	if _, err := ModulesCheckIndex([]byte("{}"), nil); !errors.Is(err, modules.ErrNotInitialized) {
		t.Fatalf("check before init: %v", err)
	}
	if err := ModulesInit(""); err == nil {
		t.Fatal("ModulesInit accepted an empty directory")
	}
	if history := ModulesHistory(); history != "[]" {
		t.Fatalf("history before init %s", history)
	}
	if out, err := ModulesEvaluate("shaper", 1); err != nil || !strings.Contains(out, `"v1 · 使用中"`) {
		t.Fatalf("built-in evaluation %s, %v", out, err)
	}
}

// The app's flow: check, stage, evaluate, activate, export; then the extension's: init, import.
func TestModulesFlow(t *testing.T) {
	x := newTestIndex(t)
	useTestModules(t, []modules.TrustedKey{x.key}, modulesTestNow)
	params := wg.DefaultThrottleParams()
	params.TrialGain, params.Dwell = 2, 90*time.Second
	paramsJSON, err := modules.EncodeThrottleParams(params)
	if err != nil {
		t.Fatal(err)
	}
	throttle := x.add(t, "throttle", "限速检测参数", "params", 2, map[string][]byte{"params.json": paramsJSON})
	builtin, _ := shaping.DefaultModel()
	builtin.Layers[len(builtin.Layers)-1].Biases[1] += 0.5
	var model strings.Builder
	if err := builtin.WriteJSON(&model); err != nil {
		t.Fatal(err)
	}
	shaper := x.add(t, "shaper", "神经网络流量整形模型", "model", 2, map[string][]byte{"model.json": []byte(model.String())})
	index, sig := x.sign(t, 1)

	app := t.TempDir()
	if err := ModulesInit(app); err != nil {
		t.Fatal(err)
	}
	check := decode[map[string]any](t, must(t)(ModulesCheckIndex(index, sig)))
	if check["seq"] != 1.0 || check["expires"] != "2027-12-02T12:00:00Z" {
		t.Fatalf("check %v", check)
	}
	available := check["available"].([]any)
	if len(available) != 2 {
		t.Fatalf("available %v", available)
	}
	for _, a := range available {
		entry := a.(map[string]any)
		for _, key := range []string{"id", "version", "title", "notes", "size", "newer"} {
			if _, ok := entry[key]; !ok {
				t.Fatalf("available entry lacks %q: %v", key, entry)
			}
		}
		if entry["newer"] != true || entry["version"] != 2.0 {
			t.Fatalf("available entry %v", entry)
		}
	}
	if err := ModulesStage("throttle", 2, throttle); err != nil {
		t.Fatal(err)
	}
	if err := ModulesStage("shaper", 2, shaper); err != nil {
		t.Fatal(err)
	}
	if err := ModulesStage("shaper", 2, throttle); err == nil {
		t.Fatal("staged another module's package")
	}
	cmp := decode[map[string]any](t, must(t)(ModulesEvaluate("throttle", 2)))
	for _, key := range []string{"id", "title", "live", "candidate", "deltaPoints", "cases", "blocking"} {
		if _, ok := cmp[key]; !ok {
			t.Fatalf("comparison lacks %q: %v", key, cmp)
		}
	}
	if cmp["candidate"].(map[string]any)["label"] != "v2 · 候选" || len(cmp["blocking"].([]any)) != 0 {
		t.Fatalf("comparison %v", cmp)
	}
	row := cmp["cases"].([]any)[0].(map[string]any)
	for _, key := range []string{"name", "input", "required", "live", "candidate", "change"} {
		if _, ok := row[key]; !ok {
			t.Fatalf("case lacks %q: %v", key, row)
		}
	}
	if err := ModulesActivate("throttle", 2); err != nil {
		t.Fatal(err)
	}
	if err := ModulesActivate("shaper", 2); err != nil {
		t.Fatal(err)
	}
	// The app's process uses the modules at once.
	if got := wg.CurrentThrottleParams(); got != params {
		t.Fatalf("throttle parameters in use %+v", got)
	}
	policy, err := selectSizePolicy(shapingNeural)
	if err != nil {
		t.Fatal(err)
	}
	// A v1 shaper package carries no channel tables: the provable shaper runs on the built-in ones.
	if p, ok := policy.(*shaping.Provable); !ok || p.Stats().Module {
		t.Fatalf("shaping mode 1 returned %T", policy)
	}
	if inUse, _ := shaping.ModelInUse(); !reflect.DeepEqual(inUse, builtin) {
		t.Fatal("the shaper module is not the model in use")
	}
	list := decode[[]map[string]any](t, ModulesList())
	if list[0]["status"] != "active" || list[0]["activeVersion"] != 2.0 || list[4]["id"] != "throttle" || list[4]["status"] != "active" {
		t.Fatalf("list after activation %v / %v", list[0], list[4])
	}
	history := decode[[]map[string]any](t, ModulesHistory())
	var kinds []string
	for _, e := range history {
		kinds = append(kinds, e["id"].(string)+" "+e["kind"].(string))
	}
	// Newest first; staging the throttle package as the shaper was refused.
	want := []string{"shaper activated", "throttle activated", "shaper refused", "shaper staged", "throttle staged"}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("history %v, want %v", kinds, want)
	}
	blob, err := ModulesExportForExtension()
	if err != nil {
		t.Fatal(err)
	}

	// The extension: a fresh process with a temporary directory.
	modulesMu.Lock()
	modulesRegistry = nil
	modulesMu.Unlock()
	wg.UseThrottle(nil)
	_ = shaping.UseModel(nil)
	if err := ModulesInit(filepath.Join(t.TempDir(), "extension")); err != nil {
		t.Fatal(err)
	}
	if wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatal("a fresh registry did not start on built-ins")
	}
	// The KTX path: the manifest and the chunks, one at a time, as the extension reads them from the keychain.
	manifest, err := ModulesTransferManifest(blob, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ModulesImportBegin([]byte(manifest)); err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(blob); off += modules.TransferChunk {
		if err := ModulesImportChunk(blob[off:min(off+modules.TransferChunk, len(blob))]); err != nil {
			t.Fatal(err)
		}
	}
	// The container carries the app's head (seq 1): the floor rises from 0 to 1.
	if floor, err := ModulesImportCommit(0); err != nil || floor != 1 {
		t.Fatalf("chunked import: floor %d, %v", floor, err)
	}
	if got := wg.CurrentThrottleParams(); got != params {
		t.Fatalf("throttle parameters after the chunked import %+v", got)
	}
	if floor, err := ModulesImportCommit(7); err == nil || floor != 7 {
		t.Fatalf("a second commit without a transfer: floor %d, %v", floor, err)
	}
	// A chunked container older than the floor is refused whole, and the floor stays.
	if err := ModulesImportBegin([]byte(manifest)); err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(blob); off += modules.TransferChunk {
		if err := ModulesImportChunk(blob[off:min(off+modules.TransferChunk, len(blob))]); err != nil {
			t.Fatal(err)
		}
	}
	if floor, err := ModulesImportCommit(2); err == nil || floor != 2 || wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatalf("a chunked container below the floor: %d, %v", floor, err)
	}
	if list := decode[[]map[string]any](t, ModulesList()); list[4]["status"] != "fallback" || list[4]["reason"] != "rollback" {
		t.Fatalf("after a refused container %v", list[4])
	}
	ModulesImportUnavailable("locked")
	if wg.CurrentThrottleParams() != wg.DefaultThrottleParams() || !strings.Contains(ModulesList(), `"reason":"locked"`) {
		t.Fatal("a locked extension kept the module")
	}
	if err := ModulesImport(blob); err != nil {
		t.Fatal(err)
	}
	if got := wg.CurrentThrottleParams(); got != params {
		t.Fatalf("imported throttle parameters %+v", got)
	}
	if inUse, _ := shaping.ModelInUse(); !reflect.DeepEqual(inUse, builtin) {
		t.Fatal("the imported shaper is not in use")
	}
	// The extension's seq floor: the blob's head has seq 1, so floor 1 keeps it and floor 2 refuses it whole.
	if floor, err := ModulesImportWithFloor(blob, -5); err != nil || floor != 1 {
		t.Fatalf("import with floor: %d, %v", floor, err)
	}
	if floor, err := ModulesImportWithFloor(blob, 2); err == nil || floor != 2 || wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatalf("an older blob than the floor: %d, %v", floor, err)
	}
	if list := decode[[]map[string]any](t, ModulesList()); list[4]["status"] != "fallback" || list[4]["reason"] != "rollback" {
		t.Fatalf("after a refused blob %v", list[4])
	}
	if err := ModulesImport(blob); err != nil {
		t.Fatal(err)
	}
	// A damaged blob drops back to built-in (core/modules tests a single changed package).
	if err := ModulesImport(blob[:len(blob)/2]); err == nil {
		t.Fatal("a damaged blob imported without an error")
	}
	if wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatal("a changed blob left the module throttle parameters in use")
	}
	if err := ModulesImport(nil); err != nil {
		t.Fatal(err)
	}

	// Back in the app: a restart re-verifies, and a rollback restores the built-ins.
	if err := ModulesInit(app); err != nil {
		t.Fatal(err)
	}
	if wg.CurrentThrottleParams() != params {
		t.Fatal("the app's active throttle module was not restored at init")
	}
	for _, id := range []string{"throttle", "shaper"} {
		if err := ModulesRollback(id); err != nil {
			t.Fatal(err)
		}
	}
	if wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatal("rollback left the module in use")
	}
	if inUse, _ := shaping.ModelInUse(); reflect.DeepEqual(inUse, builtin) {
		t.Fatal("rollback left the shaper module in use")
	}
	// The export of built-ins carries the head and no package: the extension uses its built-ins and keeps the floor.
	empty, err := ModulesExportForExtension()
	if err != nil || !modules.IsContainerV2(empty) || len(empty) > 1024 {
		t.Fatalf("export of built-ins %d bytes, %v", len(empty), err)
	}
	if floor, err := ModulesImportWithFloor(empty, 0); err != nil || floor != 1 {
		t.Fatalf("import of built-ins: floor %d, %v", floor, err)
	}
	for _, entry := range decode[[]map[string]any](t, ModulesList()) {
		if entry["status"] != "builtin" {
			t.Fatalf("after the export of built-ins %v", entry)
		}
	}
}

// The repository's published index checks with the pinned key and offers nothing newer than the built-ins.
func TestModulesPublishedIndex(t *testing.T) {
	useTestModules(t, nil, time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC))
	index, err := os.ReadFile("../../modules/index.json")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile("../../modules/index.json.sig")
	if err != nil {
		t.Fatal(err)
	}
	if err := ModulesInit(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	check := decode[struct {
		Seq       uint64 `json:"seq"`
		Available []struct {
			ID    string `json:"id"`
			Newer bool   `json:"newer"`
		} `json:"available"`
	}](t, must(t)(ModulesCheckIndex(index, sig)))
	if check.Seq < 1 || len(check.Available) != 4 {
		t.Fatalf("check %+v", check)
	}
	for _, a := range check.Available {
		if a.Newer {
			t.Fatalf("%s is offered as newer than the built-in", a.ID)
		}
	}
}

func must(t *testing.T) func(string, error) string {
	return func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

// TestModulesListUnchanged compares ModulesList of the built-in registry with its output at 9827cba (stage 11), byte
// for byte: per-definition built-in versions, self-registration and the reason field change nothing a client reads
// while every module is on its built-in version. The shaper's title and notes changed on purpose when mode 1 moved to the provable channel.
// Cuven Sulfur adds one row of its own (an old app ignores it); every other row stays byte for byte.
func TestModulesListUnchanged(t *testing.T) {
	useTestModules(t, nil, modulesTestNow)
	want, err := os.ReadFile(filepath.Join("testdata", "moduleslist-builtin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal([]byte(ModulesList()), &rows); err != nil {
		t.Fatal(err)
	}
	var kept []string
	sulfur := ""
	for _, row := range rows {
		if bytes.HasPrefix(row, []byte(`{"id":"sulfur",`)) {
			sulfur = string(row)
			continue
		}
		kept = append(kept, string(row))
	}
	if got := "[" + strings.Join(kept, ",") + "]"; got != string(want) {
		t.Fatalf("ModulesList changed:\n got %s\nwant %s", got, want)
	}
	const wantSulfur = `{"id":"sulfur","title":"Cuven Sulfur","kind":"model","group":"智能模块","notes":"识别可疑域名、发现限速。都在本机运行。","builtinVersion":1,"activeVersion":1,"stagedVersions":[],"status":"builtin","notice":"","heads":[{"id":"names","job":"识别可疑域名","site":"app","module":"domain-risk","version":1},{"id":"throttle","job":"发现限速","site":"ext","module":"throttle","version":1}],"supersedes":["domain-risk","throttle"]}`
	if sulfur != wantSulfur {
		t.Fatalf("the Sulfur row:\n got %s\nwant %s", sulfur, wantSulfur)
	}
}
