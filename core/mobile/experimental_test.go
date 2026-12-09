package mobile

import (
	"encoding/json"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// The app decodes this shape (ios/App/Experimental/ExperimentalCatalog.swift); a renamed key breaks the page.
type experimentJSON struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail"`
	Info        string   `json:"info"`
	Memory      string   `json:"memory"`
	Section     string   `json:"section"`
	Requires    []string `json:"requires"`
	RelayBit    *int     `json:"relayBit"`
	FailsClosed *bool    `json:"failsClosed"`
	Comparable  *bool    `json:"comparable"`
	Profile     *bool    `json:"profile"`
	Excludes    []string `json:"excludes"`
	Locked      *string  `json:"locked"`
	Choices     []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	} `json:"choices"`
}

func TestExperimentalListShape(t *testing.T) {
	// Every registered row, wired or not, as the page will show it once wired.
	var list []experimentJSON
	if err := json.Unmarshal([]byte(marshalJSON(experiments, "[]")), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("no features")
	}
	for _, e := range experiments {
		picker := e.Choices != nil
		if !e.Profile && !picker && (e.apply == nil) == (e.engine == nil) {
			t.Errorf("%s: a switch feature has either a seam or an engine flag", e.ID)
		}
		if picker && (e.apply != nil || e.engine == nil || e.Profile) {
			t.Errorf("%s: a picker has an engine flag, no seam and no profile field", e.ID)
		}
		if e.Profile && (e.apply != nil || e.engine != nil) {
			t.Errorf("%s: a profile feature has a seam", e.ID)
		}
		// Its field is the same in both arms, so arm B would be arm A.
		if e.Profile && e.Comparable {
			t.Errorf("%s: a profile feature cannot take part in 对比测试", e.ID)
		}
		for _, need := range e.Requires {
			if need == experimentHighSecurity {
				t.Errorf("%s: 高安全模式 is a condition, never a requirement", e.ID)
			}
		}
	}
	sections := map[string]bool{experimentSectionConnection: true, experimentSectionPrivacy: true, experimentSectionDiagnosis: true}
	needs := experimentConditions
	seen := map[string]bool{}
	for _, e := range list {
		if e.ID == "" || strings.ContainsAny(e.ID, ", ") || seen[e.ID] {
			t.Errorf("id %q is empty, repeated or not a token", e.ID)
		}
		seen[e.ID] = true
		if e.Title == "" || e.Detail == "" || e.Info == "" || e.Memory == "" {
			t.Errorf("%s: every text is required (the page notes what each feature keeps in memory)", e.ID)
		}
		if utf8.RuneCountInString(e.Detail) > 40 {
			t.Errorf("%s: the detail is one line (≤ 40 characters), got %d", e.ID, utf8.RuneCountInString(e.Detail))
		}
		if !sections[e.Section] {
			t.Errorf("%s: unknown section %q", e.ID, e.Section)
		}
		for _, r := range e.Requires {
			if !needs[r] {
				t.Errorf("%s: unknown requirement %q", e.ID, r)
			}
		}
		if e.Requires == nil || e.RelayBit == nil || e.FailsClosed == nil || e.Comparable == nil || e.Profile == nil {
			t.Errorf("%s: a field is missing from the JSON", e.ID)
		}
		for _, r := range e.Excludes {
			if !needs[r] {
				t.Errorf("%s: unknown exclusion %q", e.ID, r)
			}
		}
		if e.Locked == nil || (len(e.Excludes) > 0) != (*e.Locked != "") {
			t.Errorf("%s: a feature with exclusions says why it is locked, and only then", e.ID)
		}
		if e.Choices != nil {
			if len(e.Choices) < 2 || e.Choices[0].ID != "" {
				t.Errorf("%s: a picker has today's behaviour first (no id) and at least one other choice", e.ID)
			}
			for i, c := range e.Choices {
				if c.Title == "" {
					t.Errorf("%s: choice %d has no title", e.ID, i)
				}
				if i == 0 {
					continue
				}
				if !strings.HasPrefix(c.ID, e.ID+"-") || strings.ContainsAny(c.ID, ", ") || seen[c.ID] {
					t.Errorf("%s: choice id %q is not \"<id>-<choice>\" or is repeated", e.ID, c.ID)
				}
				seen[c.ID] = true
			}
		}
		if *e.RelayBit < -1 || *e.RelayBit > 63 {
			t.Errorf("%s: relay bit %d is outside the NEG registry", e.ID, *e.RelayBit)
		}
		// An A/B arm must never change how strict the connection is.
		if *e.FailsClosed && *e.Comparable {
			t.Errorf("%s: a fail-closed feature cannot take part in 对比测试", e.ID)
		}
		for _, claim := range []string{"无法检测", "不可检测", "匿名", "抗量子", "绝对"} {
			if strings.Contains(e.Title+e.Detail+e.Info, claim) {
				t.Errorf("%s: claim %q is never written (DESIGN15 §9)", e.ID, claim)
			}
		}
	}
	if !seen[experimentShaping] {
		t.Error("报文大小整形 left the page")
	}
}

func TestExperimentalSet(t *testing.T) {
	withoutExperimentDefaults(t) // explicit choices and arms only (TestExperimentDefaultOn covers the defaults)
	saved, reach := experiments, experimentsReachExtension
	experimentsReachExtension = true
	t.Cleanup(func() {
		experiments, experimentsReachExtension = saved, reach
		ExperimentalSet("", "", "")
	})
	switches := map[string]bool{}
	seam := func(id string) *func(bool) {
		f := func(on bool) { switches[id] = on }
		return &f
	}
	var unwired func(bool)
	experiments = append([]experiment{
		{ID: "a", RelayBit: experimentNoRelayBit, Comparable: true, apply: seam("a")},
		{ID: "b", RelayBit: experimentNoRelayBit, apply: seam("b")},
		{ID: "strict", RelayBit: experimentNoRelayBit, FailsClosed: true, apply: seam("strict")},
		{ID: "smart-only", RelayBit: experimentNoRelayBit, Requires: []string{experimentNeedsSmart}, Comparable: true,
			apply: seam("smart-only")},
		{ID: "cuven-only", RelayBit: experimentNoRelayBit, Requires: []string{experimentNeedsCuven}, apply: seam("cuven-only")},
		{ID: "newer-need", RelayBit: experimentNoRelayBit, Requires: []string{"ipv6"}, apply: seam("newer-need")},
		{ID: "unwired", RelayBit: experimentNoRelayBit, Comparable: true, apply: &unwired},
	}, saved...)

	if got := ExperimentalSet(" b ,a,,newer-app-feature,unwired,"+experimentShaping, "", "cuven,smart"); got != "a,b" {
		t.Fatalf("on = %q, want catalogue order without unknown, unwired or profile ids", got)
	}
	if !experimentOn("a") || !experimentOn("b") || !switches["a"] || !switches["b"] {
		t.Fatal("named features are off")
	}
	if experimentOn("newer-app-feature") || experimentOn(experimentShaping) || experimentOn("unwired") {
		t.Fatal("an unknown, unwired or profile-carried id was turned on")
	}
	if strings.Contains(ExperimentalList(), `"unwired"`) {
		t.Fatal("an unwired feature is listed")
	}
	// Each call replaces the whole set and turns every switch off that it does not turn on.
	if got := ExperimentalSet("b", "", ""); got != "b" || experimentOn("a") || switches["a"] {
		t.Fatalf("on = %q, a still on = %v / %v", got, experimentOn("a"), switches["a"])
	}
	if got := ExperimentalSet("", "", "cuven,smart"); got != "" || experimentOn("b") || switches["b"] {
		t.Fatalf("empty set left %q on", got)
	}
	// Requirements are enforced here, whatever the app saved; unknown conditions are ignored.
	for conditions, want := range map[string]string{
		"": "", "cuven": "cuven-only", "smart": "smart-only", "cuven,smart": "smart-only,cuven-only", "ipv6": "",
	} {
		if got := ExperimentalSet("smart-only,cuven-only,newer-need", "", conditions); got != want {
			t.Errorf("conditions %q: on = %q, want %q", conditions, got, want)
		}
	}
	// An arm adds only comparable features that never fail closed, under the same requirements.
	if got := ExperimentalSet("", "a,b,strict,smart-only", "cuven"); got != "a" {
		t.Fatalf("arm turned on %q, want only the comparable one", got)
	}
	if got := ExperimentalSet("b", "a", "cuven,high"); got != "b" {
		t.Fatalf("高安全模式: on = %q, want the saved feature and no arm", got)
	}
	if got := ExperimentalSet("strict", "", ""); got != "strict" {
		t.Fatalf("a saved fail-closed feature is the user's choice: on = %q", got)
	}
}

func TestExperimentsAreOrdered(t *testing.T) {
	seen := map[int]string{}
	for i, e := range experiments {
		if other, ok := seen[e.order]; ok {
			t.Errorf("%s and %s share order %d", e.ID, other, e.order)
		}
		seen[e.order] = e.ID
		if i > 0 && experiments[i-1].order >= e.order {
			t.Errorf("%s (order %d) after %s (order %d)", e.ID, e.order, experiments[i-1].ID, experiments[i-1].order)
		}
	}
	want := []string{experimentShaping, experimentQUICPersona, experimentACKThinning, experimentPQForward}
	for i, id := range want {
		if i >= len(experiments) || experiments[i].ID != id {
			t.Fatalf("page order %v, want %v first", ids(experiments), want)
		}
	}
}

func ids(list []experiment) []string {
	var out []string
	for _, e := range list {
		out = append(out, e.ID)
	}
	return out
}

// With every real seam wired, the real catalogue keeps its rules: nothing is listed before the extension is reached,
// the persona needs HTTPS/3, the PQ switch is never an arm, and every switch is turned off again.
func TestRealCatalogueWired(t *testing.T) {
	withoutExperimentDefaults(t) // explicit choices and arms only (TestExperimentDefaultOn covers the defaults)
	type seam struct {
		at  *func(bool)
		was func(bool)
	}
	state := map[string]bool{}
	var seams []seam
	for _, e := range experiments {
		if e.apply == nil {
			continue
		}
		id := e.ID
		seams = append(seams, seam{e.apply, *e.apply})
		*e.apply = func(on bool) { state[id] = on }
	}
	reach := experimentsReachExtension
	t.Cleanup(func() {
		for _, s := range seams {
			*s.at = s.was
		}
		experimentsReachExtension = reach
		ExperimentalSet("", "", "")
	})
	experimentsReachExtension = false
	if got := ExperimentalSet(experimentQUICPersona, "", "cuven,https3"); got != "" || strings.Contains(ExperimentalList(), experimentQUICPersona) {
		t.Fatalf("before the extension is reached: on %q", got)
	}
	experimentsReachExtension = true
	if got := ExperimentalSet(experimentQUICPersona, "", "cuven,rawudp"); got != "" {
		t.Errorf("persona without HTTPS/3: on %q", got)
	}
	if got := ExperimentalSet("", experimentPQForward+","+experimentQUICPersona, "cuven,https3"); got != experimentQUICPersona {
		t.Errorf("arm turned on %q, want only the persona", got)
	}
	if got := ExperimentalSet(experimentPQForward, "", "cuven,https3,smart"); got != experimentPQForward {
		t.Errorf("saved PQ in smart mode: on %q", got)
	}
	ExperimentalSet("", "", "cuven,https3")
	for id, on := range state {
		if on {
			t.Errorf("%s left on", id)
		}
	}
}

// The 精简确认包 switch really reaches edge's ackThinning, and never through an arm in 高安全模式.
func TestExperimentalSetFlipsACKThinning(t *testing.T) {
	reach, was := experimentsReachExtension, ackThinning.Load()
	experimentsReachExtension = true
	t.Cleanup(func() {
		ExperimentalSet("", "", "")
		experimentsReachExtension = reach
		ackThinning.Store(was)
	})
	if ExperimentalSet(experimentACKThinning, "", "cuven"); !ackThinning.Load() {
		t.Fatal("saved 精简确认包 left ackThinning off")
	}
	if ExperimentalSet("", "", "cuven"); ackThinning.Load() {
		t.Fatal("ackThinning stayed on without the switch")
	}
	if ExperimentalSet("", experimentACKThinning, "cuven,high"); ackThinning.Load() {
		t.Fatal("an arm turned ackThinning on in 高安全模式")
	}
}

// The extension hands every start to ExperimentalSet, so wired switches are listed by default.
func TestWiredSwitchesAreListedByDefault(t *testing.T) {
	if !experimentsReachExtension {
		t.Fatal("experimentsReachExtension is off: the extension wiring (PacketTunnelProvider.begin) is in place")
	}
	if !strings.Contains(ExperimentalList(), `"id":"`+experimentACKThinning+`"`) {
		t.Fatal("精简确认包 is wired but not listed")
	}
}

// The 报文大小整形 copy is tied to the shaper mode 1 runs: while the Info promises 「不会小于默认填充」,
// no size the policy draws is below the deterministic bucket of its envelope.
func TestShapingCopyMatchesTheFloor(t *testing.T) {
	var info string
	for _, e := range experiments {
		if e.ID == experimentShaping {
			info = e.Info
		}
	}
	if !strings.Contains(info, "不会小于默认填充") {
		t.Skip("the copy makes no floor claim")
	}
	policy, err := selectSizePolicy(shapingNeural)
	if err != nil || policy == nil {
		t.Fatalf("mode 1 policy: %v", err)
	}
	const maxWire = 1400
	draws := 0
	for i := 0; draws < 10000; i++ {
		minWire := 40 + i%1300
		for _, direction := range []cuventransport.Direction{cuventransport.ClientToServer, cuventransport.ServerToClient} {
			size := policy.TargetSize(direction, cuventransport.Data, minWire, maxWire)
			if floor := cuventransport.BucketSize(1, minWire, maxWire); size < floor {
				t.Fatalf("minWire %d: drew %d, below the default bucket %d, yet the copy says 「不会小于默认填充」", minWire, size, floor)
			}
			draws++
		}
	}
}

func TestExperimentalSetPicker(t *testing.T) {
	saved, reach := experiments, experimentsReachExtension
	experimentsReachExtension = true
	t.Cleanup(func() {
		experiments, experimentsReachExtension = saved, reach
		ExperimentalSet("", "", "")
	})
	wired, unwired := true, false
	var fitOn bool
	fit := func(on bool) { fitOn = on }
	choices := []experimentChoice{{Title: "默认"}, {ID: "cc-x", Title: "X", Armable: true}, {ID: "cc-y", Title: "Y", Armable: true},
		{ID: "cc-z", Title: "Z (gated)"}}
	experiments = []experiment{
		{ID: "cc", RelayBit: experimentNoRelayBit, Comparable: true, Requires: []string{experimentNeedsHTTPS3},
			Excludes: []string{experimentHighSecurity}, Locked: "locked", Choices: choices, engine: &wired},
		{ID: "dark", RelayBit: experimentNoRelayBit, Comparable: true,
			Choices: []experimentChoice{{Title: "默认"}, {ID: "dark-z", Title: "Z"}}, engine: &unwired},
		{ID: "fit", RelayBit: experimentNoRelayBit, Comparable: true, Requires: []string{experimentNeedsHTTPS3},
			Excludes: []string{experimentHighSecurity, experimentNeedsSmart}, Locked: "locked", apply: &fit},
	}
	cases := []struct {
		name, saved, arm, conditions, want string
	}{
		{"saved choice", "cc-x", "", "https3", "cc-x"},
		{"the picker's own id turns nothing on", "cc", "", "https3", ""},
		{"two saved choices conflict: today's behaviour", "cc-x,cc-y", "", "https3", ""},
		{"arm choice from today's behaviour", "", "cc-y", "https3", "cc-y"},
		{"a choice not armable is refused as an arm", "", "cc-z", "https3", ""},
		{"but may be saved", "cc-z", "", "https3", "cc-z"},
		{"the saved choice wins over the arm", "cc-x", "cc-y", "https3", "cc-x"},
		{"two arm choices conflict", "", "cc-x,cc-y", "https3", ""},
		{"no arm in 高安全模式", "", "cc-y", "https3,high", ""},
		{"高安全模式 keeps today's behaviour", "cc-x", "", "https3,high", ""},
		{"requirement not met", "cc-x", "", "rawudp", ""},
		{"a picker the engine does not take is off", "dark-z", "dark-z", "https3", ""},
		{"switch excluded in 智能模式", "fit", "", "https3,smart", ""},
		{"switch excluded in 高安全模式", "fit", "", "https3,high", ""},
		{"switch in 标准", "fit", "", "https3", "fit"},
		{"switch arm in 标准", "", "fit", "https3", "fit"},
		{"both", "cc-y,fit", "", "https3", "cc-y,fit"},
	}
	for _, c := range cases {
		got := ExperimentalSet(c.saved, c.arm, c.conditions)
		if got != c.want {
			t.Errorf("%s: on = %q, want %q", c.name, got, c.want)
		}
		if fitOn != strings.Contains(c.want, "fit") {
			t.Errorf("%s: the switch is %v", c.name, fitOn)
		}
		for _, id := range []string{"cc-x", "cc-y", "fit"} {
			if experimentOn(id) != strings.Contains(","+c.want+",", ","+id+",") {
				t.Errorf("%s: experimentOn(%s) = %v", c.name, id, experimentOn(id))
			}
		}
	}
	var listed []experimentJSON
	if err := json.Unmarshal([]byte(ExperimentalList()), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].ID != "cc" || listed[1].ID != "fit" {
		t.Errorf("listed %+v, want the wired picker and the switch only", listed)
	}
}

// The extension maps the on choice to Engine.SetTunnelCC's mode by its place in the picker
// (ios/Shared/ExperimentalStart.swift tunnelCCMode): 1 断路器, 2 BBRv3; the first choice (no id) calls nothing, so the
// engine's default (自动) holds (DESIGN17 E7).
func TestTunnelCCChoicesAreEngineModes(t *testing.T) {
	for _, e := range experiments {
		if e.ID != experimentTunnelCC {
			continue
		}
		want := []string{"", "tunnel-cc-breaker", "tunnel-cc-bbr3"}
		if len(e.Choices) != len(want) {
			t.Fatalf("choices %+v", e.Choices)
		}
		for mode, c := range e.Choices {
			if c.ID != want[mode] {
				t.Errorf("mode %d is %q, want %q", mode, c.ID, want[mode])
			}
		}
		if e.Choices[0].Title != "自动（默认）" {
			t.Errorf("the default choice reads %q, want 自动（默认）", e.Choices[0].Title)
		}
		if !strings.Contains(e.Info, "HTTP/3") || !strings.Contains(e.Info, "尚未经过实地测试") ||
			!strings.Contains(e.Info, "服务器支持") {
			t.Error("the ⓘ says it is HTTP/3 only, untested in the field, and download needs the server")
		}
		if len(e.Excludes) != 1 || e.Excludes[0] != experimentHighSecurity {
			t.Error("高安全模式 never changes the controller (E4)")
		}
		return
	}
	t.Fatal("隧道拥塞控制 is not in the catalogue")
}

// 连接前先确认目标 is a switch the engine takes as a start parameter: listed without a seam, on for Hysteria 2 only,
// in 高安全模式 too (it only makes connect() stricter), never for Cuven Solomon.
func TestDialFirstIsAnEngineSwitch(t *testing.T) {
	t.Cleanup(func() { ExperimentalSet("", "", "") })
	var listed []experimentJSON
	if err := json.Unmarshal([]byte(ExperimentalList()), &listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range listed {
		found = found || e.ID == experimentDialFirst
	}
	if !found {
		t.Fatal("连接前先确认目标 is not listed")
	}
	for _, c := range []struct {
		saved, arm, conditions string
		on                     bool
	}{
		// 例外网络's direct relay only (Hysteria 2 left the client): no transport requirement.
		{"dial-first", "", "cuven,https3", true},
		{"dial-first", "", "cuven,https3,high", true},
		{"", "dial-first", "cuven,https3", true},
		{"", "dial-first", "cuven,https3,high", false},
		{"dial-first", "", "", true},
		{"dial-first", "", "rome", true},
		{"", "dial-first", "rome", true},
	} {
		got := ExperimentalSet(c.saved, c.arm, c.conditions)
		if strings.Contains(","+got+",", ",dial-first,") != c.on || experimentOn(experimentDialFirst) != c.on {
			t.Errorf("%+v: on = %q", c, got)
		}
	}
}

// 提前安装隧道设置 is refused with a second profile configured (the extension would do nothing there).
func TestEarlySettingsExcludesFallback(t *testing.T) {
	withoutExperimentDefaults(t) // explicit choices and arms only (TestExperimentDefaultOn covers the defaults)
	t.Cleanup(func() { ExperimentalSet("", "", "") })
	if got := ExperimentalSet(experimentEarlySettings, "", "hy2"); got != experimentEarlySettings {
		t.Fatalf("on = %q", got)
	}
	if got := ExperimentalSet(experimentEarlySettings, "", "hy2,fallback"); got != "" {
		t.Fatalf("with fallback on = %q", got)
	}
	if got := ExperimentalSet("", experimentEarlySettings, "cuven,https3,fallback"); got != "" {
		t.Fatalf("arm with fallback on = %q", got)
	}
	// A smart pair has a second profile too (the app sends "smart", not "fallback", for it).
	if got := ExperimentalSet(experimentEarlySettings, "", "cuven,https3,smart"); got != "" {
		t.Fatalf("smart on = %q", got)
	}
}

// 唤醒后立即重连 is for Cuven Solomon only (Hysteria 2 already redials on that rule) and may be an arm outside 高安全模式.
func TestWakeRedialNeedsSolomon(t *testing.T) {
	withoutExperimentDefaults(t) // explicit choices and arms only (TestExperimentDefaultOn covers the defaults)
	t.Cleanup(func() { ExperimentalSet("", "", "") })
	if got := ExperimentalSet(experimentWakeRedial, "", "cuven,rawudp"); got != experimentWakeRedial {
		t.Fatalf("on = %q", got)
	}
	if got := ExperimentalSet(experimentWakeRedial, "", "hy2"); got != "" {
		t.Fatalf("hy2 on = %q", got)
	}
	if got := ExperimentalSet("", experimentWakeRedial, "cuven,https3"); got != experimentWakeRedial {
		t.Fatalf("arm on = %q", got)
	}
	if got := ExperimentalSet("", experimentWakeRedial, "cuven,https3,high"); got != "" {
		t.Fatalf("arm in 高安全模式 on = %q", got)
	}
}

// 快速恢复连接: Cuven Solomon on HTTPS/3 only, never in 高安全模式 or 智能模式, listed only once its seam is set.
func TestFastResumeConditions(t *testing.T) {
	withoutExperimentDefaults(t) // explicit choices and arms only (TestExperimentDefaultOn covers the defaults)
	if setFastResume == nil || !strings.Contains(ExperimentalList(), `"id":"fast-resume"`) {
		t.Fatal("快速恢复连接 is not wired to wg.SetFastResume and listed")
	}
	// The seam is hs's switch itself, not a stand-in.
	setFastResume(true)
	if !wg.FastResume() {
		t.Fatal("the switch does not reach wg.FastResume")
	}
	setFastResume(false)
	if wg.FastResume() {
		t.Fatal("the switch does not turn wg.FastResume off")
	}
	var got []bool
	saved := setFastResume
	setFastResume = func(on bool) { got = append(got, on) }
	t.Cleanup(func() { setFastResume = saved; ExperimentalSet("", "", "") })
	if !strings.Contains(ExperimentalList(), `"id":"fast-resume"`) {
		t.Fatal("not listed with its seam set")
	}
	for _, c := range []struct {
		conditions string
		on         bool
	}{
		{"cuven,https3", true},
		{"cuven,rawudp", false},
		{"hy2", false},
		{"cuven,https3,high", false},
		{"cuven,https3,smart", false},
	} {
		// Default-on rows (DefaultOn) may be listed too: look for this one.
		on := slices.Contains(strings.Split(ExperimentalSet(experimentFastResume, "", c.conditions), ","), experimentFastResume)
		if on != c.on || got[len(got)-1] != c.on {
			t.Errorf("%s: on = %v, switch = %v", c.conditions, on, got[len(got)-1])
		}
	}
	setFastResume = nil
	if strings.Contains(ExperimentalList(), `"id":"fast-resume"`) {
		t.Fatal("listed without its seam")
	}
}

// 快速恢复连接's claims: where the tickets live (the extension process, not the app; not cleared on disconnect) and
// what goes without forward secrecy.
func TestFastResumeClaims(t *testing.T) {
	var row experiment
	for _, e := range experiments {
		if e.ID == experimentFastResume {
			row = e
		}
	}
	if row.Memory != "恢复凭据和服务器的设置保存在本机钥匙串（只在本设备，不同步，只用于这台服务器和密钥），删除配置和密钥时删除；高安全模式下不保存。" {
		t.Errorf("memory = %q", row.Memory)
	}
	for _, want := range []string{"隧道扩展重新启动后的第一次连接也能节省这次往返（时间限制相同）。", "握手完成前发出的连接请求没有前向保密（不含网页或应用数据）。",
		"开启 QUIC 握手伪装时不生效", "-early-data", "实验室 80 ms 往返时延下重连约快 80 毫秒（约一次往返），尚未经过实地测试。", "不到 24 小时", "被重放的请求不会转发任何数据。",
		"开启后的第一次连接只记下服务器的设置，之后的连接才节省这次往返。",
		"省不了这次往返", "如果握手比平常慢，本次会改用普通方式重新连接，比不开启时慢一些；不会因此改成先用 TCP。"} {
		if !strings.Contains(row.Info, want) {
			t.Errorf("info lacks %q", want)
		}
	}
	for _, wrong := range []string{"应用重新启动", "断开或退出即清除", "更快", "被重放的请求不会建立会话", "这个网络之后也会先用 TCP", "这次省不了往返", "效果尚未测量", "仍是普通连接", "只在内存里"} {
		if strings.Contains(row.Info+row.Memory, wrong) {
			t.Errorf("claims %q", wrong)
		}
	}
}

// 隧道拥塞控制 is listed with its three choices (自动 the default, no separate 自动 choice), and BBRv3's ⓘ says it runs NewReno until it passes its gate (no
// sentence about behaviour users do not get).
func TestTunnelCCListedAndHonest(t *testing.T) {
	list := ExperimentalList()
	for _, id := range []string{`"id":"tunnel-cc"`, `"tunnel-cc-breaker"`, `"tunnel-cc-bbr3"`, `"title":"自动（默认）"`} {
		if !strings.Contains(list, id) {
			t.Errorf("not listed: %s", id)
		}
	}
	for _, wrong := range []string{`"tunnel-cc-auto"`, "NewReno（默认）", "自动（实验性）"} {
		if strings.Contains(list, wrong) {
			t.Errorf("listed: %s", wrong)
		}
	}
	var info string
	for _, e := range experiments {
		if e.ID == experimentTunnelCC {
			info = e.Info
		}
	}
	// What each choice runs today: the relay never installs 断路器; BBRv3 runs experimentally under the push; 自动
	// follows the lead's table (policer NewReno; lossy or long: the loss-tolerant uploader up, BBRv1 down; else BBRv3 up,
	// BBRv1 down).
	want := []string{"断路器：需要服务器支持，目前的服务器尚不提供，选择后按 NewReno 运行。",
		"受到限速时用 NewReno", "丢包多或线路本身的往返延迟在 80 毫秒以上时上传用能容忍丢包的 BBRv1（按测得的随机丢包多发相应的数据，最多 25%），下载用 BBRv1",
		"其他情况上传用 BBRv3，下载请服务器用 BBRv1", "下载从下次连接起生效", "监控页显示实际使用的算法",
		"选择断路器时下载方向保持服务器默认算法",
		tunnelCCWithTCPTerm}
	if pushAutoCC {
		want = append(want, "BBRv3：上传用 BBRv3（尚未通过实验室门槛，按实验性启用）")
	} else {
		want = append(want, tunnelCCBBR3Gated)
	}
	for _, w := range want {
		if !strings.Contains(info, w) {
			t.Errorf("info lacks %q", w)
		}
	}
	for _, wrong := range []string{"在干净的线路上可能更慢", "丢包时可能更稳定", "改用自研 BBRv3", tunnelCCAutoAsNewReno,
		"改用断路器"} {
		if strings.Contains(info, wrong) {
			t.Errorf("info claims %q", wrong)
		}
	}
}

// TestTunnelCCGatedChoicesAreNotArmable: an arm never turns on a choice the relay would refuse (断路器: the relay does
// not install it) or one excluded in 高安全 or 智能; the choice that runs (BBRv3 under the push) arms in 标准 only.
// A saved choice is kept either way.
func TestTunnelCCGatedChoicesAreNotArmable(t *testing.T) {
	withoutExperimentDefaults(t) // explicit choices and arms only (TestExperimentDefaultOn covers the defaults)
	t.Cleanup(func() { ExperimentalSet("", "", "") })
	runs := map[string]bool{experimentTunnelCCBreaker: false, experimentTunnelCCBBR3: pushAutoCC}
	for id, armable := range runs {
		if got := ExperimentalSet("", id, "cuven,https3"); strings.Contains(got, id) != armable {
			t.Errorf("arm %s in 标准: %q, armable %v", id, got, armable)
		}
		for _, conditions := range []string{"cuven,https3,high"} { // the row's Excludes (高安全, E4)
			if got := ExperimentalSet("", id, conditions); strings.Contains(got, id) {
				t.Errorf("arm %s accepted with %s: %q", id, conditions, got)
			}
		}
		if got := ExperimentalSet(id, "", "cuven,https3"); !strings.Contains(got, id) {
			t.Errorf("saved %s refused: %q", id, got)
		}
	}
	list := ExperimentalList()
	if strings.Contains(list, `"id":"tunnel-cc-breaker","title":"断路器（实验性）","armable":true`) {
		t.Errorf("断路器 is listed armable: %s", list)
	}
}

// 唤醒后立即重连's claims follow the core that owns the redial (wg/idle.go): the carrier's idle timeout, only the carrier
// replaced (no new WireGuard handshake), a fresh carrier kept; none of the app-side redial's old claims.
func TestWakeRedialClaims(t *testing.T) {
	var info string
	for _, e := range experiments {
		if e.ID == experimentWakeRedial {
			info = e.Info
		}
	}
	for _, want := range []string{wakeRedialWhen, wakeRedialKeeps, wakeRedialCost, "HTTP/3 通道 30 秒", "按服务器的默认设置 60 秒计",
		"换通道本身不会多一次 WireGuard 握手", "唤醒时没有可用网络，则在网络恢复后立即更换通道。", "效果尚未在设备上测量"} {
		if !strings.Contains(info, want) {
			t.Errorf("info lacks %q", want)
		}
	}
	for _, wrong := range []string{"超过 30 秒没有收到服务器的任何数据", "含 WireGuard 握手", "完整重连", "Hysteria 2 现在也按同样的规则重连", "不重新握手", "没有可用网络时不会尝试", "网络恢复后按现在的方式恢复连接"} {
		if strings.Contains(info, wrong) {
			t.Errorf("info still claims %q", wrong)
		}
	}
}

// TCP 加速's honest claims (DECISIONS #7): what the relay sees, that it needs -tcp-termination, the lab number as
// lab only, and its exclusions; and the engine asks for it only with the switch on, on HTTPS/3, outside 高安全模式.
func TestTCPTermClaims(t *testing.T) {
	withoutExperimentDefaults(t) // explicit choices and arms only (TestExperimentDefaultOn covers the defaults)
	var row experiment
	for _, e := range experiments {
		if e.ID == experimentTCPTerm {
			row = e
		}
	}
	for _, want := range []string{
		"服务器终止设备的 TCP 连接并自己连接目标：它在自己的内存中能看到每条 TCP 连接的目标地址、端口和传输的字节（HTTPS 的内容仍是端到端加密的），网站看到的是服务器发起的 TCP 连接。",
		"需要服务器开启 -tcp-termination（一键部署的新服务器默认开启；旧版服务器不支持时自动保持关闭），否则和现在一样。",
		"有丢包时两个方向都使用能容忍丢包的拥塞控制。",
		"实验室 80 ms 往返时延、10 次测量：1 % 丢包时下载、上传都约 19 Mbit/s，WireGuard 约 1.1–1.2 Mbit/s；3 % 丢包时下载、上传都约 19 Mbit/s，WireGuard 约 0.6 Mbit/s。尚未经过实地测试。",
		"UDP（包括 QUIC）仍经 WireGuard", "下次连接时生效。", "通道重连或切换时，所有代连中的 TCP 连接都会被重置（经 WireGuard 的连接不受影响）。",
	} {
		if !strings.Contains(row.Info, want) {
			t.Errorf("info lacks %q", want)
		}
	}
	for _, wrong := range []string{"更快", "不会看到", "看不到", "无隐私代价"} {
		if strings.Contains(row.Info+row.Detail+row.Memory, wrong) {
			t.Errorf("claims %q", wrong)
		}
	}
	if row.Memory != "不写入存储：代连中的 TCP 连接（目标地址和端口）只在隧道扩展的内存中，连接结束后约 2 分钟删除；服务器也只在内存中处理它们。" {
		t.Errorf("memory = %q", row.Memory)
	}
	if !slices.Contains(row.Excludes, experimentHighSecurity) || !slices.Contains(row.Excludes, experimentNeedsSmart) ||
		!slices.Contains(row.Requires, experimentNeedsHTTPS3) || row.RelayBit != int(cuventransport.NegTrm) ||
		row.Comparable {
		t.Errorf("row gates: requires %v, excludes %v, relay bit %d", row.Requires, row.Excludes, row.RelayBit)
	}
	saved, savedSmart := tcpTermination.Load(), experimentsSmart.Load()
	t.Cleanup(func() { ExperimentalSet("", "", ""); tcpTermination.Store(saved); experimentsSmart.Store(savedSmart) })
	// Never a 对比测试 arm: an arm id alone does not turn it on.
	// (DefaultOn: the user's "no-tcp-term" stands, and an arm does not override it.)
	if on := ExperimentalSet("no-"+experimentTCPTerm, experimentTCPTerm, "cuven,https3"); strings.Contains(on, experimentTCPTerm) || tcpTermination.Load() {
		t.Errorf("an arm turned TCP 加速 on: %q", on)
	}
	// 智能模式: the switch stays off, and tcpTermConfig refuses even with the switch forced on.
	ExperimentalSet(experimentTCPTerm, "", "cuven,https3,smart")
	tcpTermination.Store(true)
	if got, mode := tcpTermConfig(true, false); got || mode != wg.ModeUnset {
		t.Errorf("智能模式: %v %v", got, mode)
	}
	if on := ExperimentalSet(experimentTCPTerm, "", "cuven,https3"); on != experimentTCPTerm || !tcpTermination.Load() {
		t.Errorf("saved in 标准: %q, switch %v", on, tcpTermination.Load())
	}
	for _, c := range []struct {
		on, https3, high bool
		want             bool
	}{{false, true, false, false}, {true, true, false, true}, {true, false, false, false}, {true, true, true, false}} {
		tcpTermination.Store(c.on)
		got, mode := tcpTermConfig(c.https3, c.high)
		if got != c.want || (got && mode != wg.ModeStandard) || (!got && mode != wg.ModeUnset) {
			t.Errorf("switch %v https3 %v high %v: %v %v", c.on, c.https3, c.high, got, mode)
		}
	}
}

// 监控 names TCP-TERM's BBRv1 upload controller ("bbr1"), which no 隧道拥塞控制 choice asks for.
func TestCCNameReportsBBR1(t *testing.T) {
	if got := ccName(int64(wg.TunnelCCBBR1)); got != "bbr1" {
		t.Errorf("ccName(TunnelCCBBR1) = %q", got)
	}
	if got := ccName(tunnelCCAuto); got != "" {
		t.Errorf("ccName(auto) = %q, want none (never in effect)", got)
	}
}

// TestTunnelCCNoChoiceIsAuto: with no 隧道拥塞控制 choice on, the extension calls no SetTunnelCC
// (ios/Tunnel/PacketTunnelProvider.swift), so a new engine's mode holds, and that is 自动; a configuration saved with
// the withdrawn "tunnel-cc-auto" turns nothing on and gets the same default.
func TestTunnelCCNoChoiceIsAuto(t *testing.T) {
	withoutExperimentDefaults(t)
	t.Cleanup(func() { ExperimentalSet("", "", "") })
	if got := NewEngine().tunnelCCMode(); got != tunnelCCAuto {
		t.Fatalf("a new engine's tunnel CC is %d, want 自动 (%d)", got, tunnelCCAuto)
	}
	if got := ExperimentalSet(experimentTunnelCCAuto, "", "cuven,https3"); strings.Contains(got, "tunnel-cc") {
		t.Fatalf("a saved tunnel-cc-auto turned on %q; the extension would then call SetTunnelCC", got)
	}
}
