package mobile

import (
	"encoding/json"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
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
		if !e.Profile && e.apply == nil {
			t.Errorf("%s: a switch feature has no seam", e.ID)
		}
		if e.Profile && e.apply != nil {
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
