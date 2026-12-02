package mobile

import (
	"encoding/json"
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
	saved := experiments
	t.Cleanup(func() {
		experiments = saved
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
	if got := ExperimentalSet("strict", "", ""); got != "strict" {
		t.Fatalf("a saved fail-closed feature is the user's choice: on = %q", got)
	}
}
