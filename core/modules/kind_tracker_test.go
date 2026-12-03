//go:build trackercore

package modules

import (
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// Every built-in case of tracker-core passes on the built-in payload, and fails on a payload that breaks it.
func TestTrackerCasesOnBuiltin(t *testing.T) {
	def := trackerDefinition()
	payload, err := def.builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range def.cases {
		if err := def.checkCase(c); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if r := def.run(payload, c); !r.Pass {
			t.Errorf("%s (%s): %s", c.Name, c.Input, r.Output)
		}
	}
}

func TestTrackerLoadRefuses(t *testing.T) {
	files := maps.Clone(trackerdata.BuiltinFiles())
	if _, err := loadTracker(files); err != nil {
		t.Fatalf("built-in files refused: %v", err)
	}
	// A public suffix as a catalogue entry would block unrelated sites.
	bad := maps.Clone(files)
	bad[trackerdata.CatalogFile] = []byte(strings.Replace(string(files[trackerdata.CatalogFile]), `"googleadservices.com"`, `"googleadservices.com","co.uk"`, 1))
	if _, err := loadTracker(bad); !errors.Is(err, ErrBounds) {
		t.Fatalf("public suffix: %v", err)
	}
	// A multi-tenant zone likewise.
	bad[trackerdata.CatalogFile] = []byte(strings.Replace(string(files[trackerdata.CatalogFile]), `"googleadservices.com"`, `"googleadservices.com","github.io"`, 1))
	if _, err := loadTracker(bad); !errors.Is(err, ErrBounds) {
		t.Fatalf("multi-tenant: %v", err)
	}
	// The never-block list only grows.
	shrunk := maps.Clone(files)
	shrunk[trackerdata.AllowFile] = []byte(strings.Replace(string(files[trackerdata.AllowFile]), "\napi.revenuecat.com\n", "\n", 1))
	if _, err := loadTracker(shrunk); !errors.Is(err, ErrBounds) {
		t.Fatalf("a removed never-block entry: %v", err)
	}
	bad[trackerdata.CatalogFile] = []byte("{")
	if _, err := loadTracker(bad); !errors.Is(err, ErrFormat) {
		t.Fatalf("format: %v", err)
	}
}

func TestTrackerCaseCheck(t *testing.T) {
	for _, c := range []Case{{Input: "x.example", Expect: "maybe"}, {Input: "not a name", Expect: expectBlocked}, {Input: "1.2.3.4", Expect: expectPassed}} {
		if trackerDefinition().checkCase(c) == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

// The I4 floor: an update that demotes a built-in verified service to documented is refused (verified only grows).
func TestTrackerVerifiedOnlyGrows(t *testing.T) {
	files := maps.Clone(trackerdata.BuiltinFiles())
	var doc struct {
		V        int              `json:"v"`
		Services []map[string]any `json:"services"`
	}
	if err := json.Unmarshal(files[trackerdata.CatalogFile], &doc); err != nil {
		t.Fatal(err)
	}
	demotedOne := false
	for _, s := range doc.Services {
		if s["tier"] == "verified" && s["documented"] == nil {
			s["tier"] = "documented"
			delete(s, "sources")
			demotedOne = true
			break
		}
	}
	if !demotedOne {
		t.Fatal("no verified service without documented names in the built-in")
	}
	out, _ := json.Marshal(doc)
	demoted := maps.Clone(files)
	demoted[trackerdata.CatalogFile] = out
	if _, err := loadTracker(demoted); !errors.Is(err, ErrBounds) {
		t.Fatalf("a demoted verified service: %v", err)
	}

	// Ids are append-only: a verified zone moved to another id (every field but id swapped between two verified
	// services), or a built-in id reused for another service, is refused.
	swap := func(a, b uint16, fields bool) map[string][]byte {
		t.Helper()
		var doc struct {
			V        int              `json:"v"`
			Services []map[string]any `json:"services"`
		}
		if err := json.Unmarshal(files[trackerdata.CatalogFile], &doc); err != nil {
			t.Fatal(err)
		}
		var sa, sb map[string]any
		for _, s := range doc.Services {
			switch uint16(s["id"].(float64)) {
			case a:
				sa = s
			case b:
				sb = s
			}
		}
		if sa == nil || sb == nil || sa["tier"] != "verified" || sb["tier"] != "verified" {
			t.Fatalf("services %d and %d are not both verified in the built-in", a, b)
		}
		if fields {
			for k := range sa {
				if k != "id" {
					sa[k], sb[k] = sb[k], sa[k]
				}
			}
			for k := range sb {
				if _, ok := sa[k]; !ok && k != "id" {
					sa[k] = sb[k]
					delete(sb, k)
				}
			}
		} else {
			sa["name"] = sb["name"]
		}
		out, _ := json.Marshal(doc)
		edited := maps.Clone(files)
		edited[trackerdata.CatalogFile] = out
		return edited
	}
	if _, err := loadTracker(swap(3, 54, true)); !errors.Is(err, ErrBounds) {
		t.Fatalf("services 3 and 54 swapped: %v", err)
	}
	if _, err := loadTracker(swap(3, 54, false)); !errors.Is(err, ErrBounds) {
		t.Fatalf("id 3 reused for another service: %v", err)
	}

	// A built-in verified zone handed to another service with every Name unchanged: cdn.mxpnl.com (Mixpanel, 54)
	// moved to 3, or a more specific verified suffix inside google-analytics.com (3) given to 54. Either way a 放行 of
	// the other service would unblock it.
	edit := func(f func(byID map[uint16]map[string]any)) map[string][]byte {
		t.Helper()
		var doc struct {
			V        int              `json:"v"`
			Services []map[string]any `json:"services"`
		}
		if err := json.Unmarshal(files[trackerdata.CatalogFile], &doc); err != nil {
			t.Fatal(err)
		}
		byID := map[uint16]map[string]any{}
		for _, s := range doc.Services {
			byID[uint16(s["id"].(float64))] = s
		}
		f(byID)
		out, _ := json.Marshal(doc)
		edited := maps.Clone(files)
		edited[trackerdata.CatalogFile] = out
		return edited
	}
	give := func(s map[string]any, name string) {
		s["suffixes"] = append(s["suffixes"].([]any), name)
		s["sources"] = append(s["sources"].([]any), map[string]any{"url": "https://example.com/doc", "names": []any{name}})
	}
	drop := func(byID map[uint16]map[string]any) {
		mixpanel := byID[54]
		kept := []any{}
		for _, n := range mixpanel["suffixes"].([]any) {
			if n != "cdn.mxpnl.com" {
				kept = append(kept, n)
			}
		}
		if len(kept) != len(mixpanel["suffixes"].([]any))-1 {
			t.Fatal("cdn.mxpnl.com is not Mixpanel's in the built-in")
		}
		mixpanel["suffixes"] = kept
		for _, src := range mixpanel["sources"].([]any) {
			src := src.(map[string]any)
			names := []any{}
			for _, n := range src["names"].([]any) {
				if n != "cdn.mxpnl.com" {
					names = append(names, n)
				}
			}
			src["names"] = names
		}
	}
	// Deleting a built-in verified suffix (Churn allows 10 % of removals) is refused by the floor alone.
	deleted := edit(drop)
	if _, err := loadTracker(deleted); !errors.Is(err, ErrBounds) {
		t.Fatalf("cdn.mxpnl.com deleted from 54: %v", err)
	}
	if c, err := trackerdata.Load(deleted, 1); err != nil || !trackerdata.Churn(trackerdata.Builtin(), c) {
		t.Fatalf("the deleting catalogue must be well formed and within churn, so only the floor refuses it: %v", err)
	}
	moved := edit(func(byID map[uint16]map[string]any) {
		drop(byID)
		give(byID[3], "cdn.mxpnl.com")
	})
	if _, err := loadTracker(moved); !errors.Is(err, ErrBounds) {
		t.Fatalf("cdn.mxpnl.com moved from 54 to 3: %v", err)
	}
	if _, err := trackerdata.Load(moved, 1); err != nil {
		t.Fatalf("the moved catalogue must be well formed, so only the floor refuses it: %v", err)
	}
	inner := edit(func(byID map[uint16]map[string]any) { give(byID[54], "ssl.google-analytics.com") })
	if _, err := loadTracker(inner); !errors.Is(err, ErrBounds) {
		t.Fatalf("ssl.google-analytics.com given to 54: %v", err)
	}
	if _, err := trackerdata.Load(inner, 1); err != nil {
		t.Fatalf("the nested catalogue must be well formed, so only loadTracker refuses it: %v", err)
	}

	// A documented service nested inside a built-in verified zone would make its names count-only.
	if err := json.Unmarshal(files[trackerdata.CatalogFile], &doc); err != nil {
		t.Fatal(err)
	}
	if ga := trackerdata.Builtin().Service(3); ga == nil || !ga.Verified() || ga.Suffixes[0] != "google-analytics.com" {
		t.Fatal("google-analytics.com is not verified in the built-in")
	}
	doc.Services = append(doc.Services, map[string]any{"id": 9000, "name": "nested", "cat": "analytics", "evidence": "https://example.com/doc", "breaks": "", "ack": false,
		"tier": "documented", "suffixes": []string{"ssl.google-analytics.com", "www.google-analytics.com"}})
	out, _ = json.Marshal(doc)
	nested := maps.Clone(files)
	nested[trackerdata.CatalogFile] = out
	if _, err := loadTracker(nested); !errors.Is(err, ErrBounds) {
		t.Fatalf("a documented service inside a verified zone: %v", err)
	}
}

// The module card tells blocking from counting: a documented must-block probe prints 只计数, never 拦截.
func TestTrackerCaseOutputsFollowTiers(t *testing.T) {
	def := trackerDefinition()
	payload, _ := def.builtin()
	counted, blocking := 0, 0
	for _, c := range def.cases {
		r := def.run(payload, c)
		switch c.Expect {
		case expectCounted:
			counted++
			if !strings.Contains(r.Output, "只计数") {
				t.Errorf("%s: %s", c.Input, r.Output)
			}
		case expectBlocked:
			blocking++
			if !strings.HasPrefix(r.Output, "拦截") {
				t.Errorf("%s: %s", c.Input, r.Output)
			}
		}
	}
	// The built-in's split (docs/roadmap/handoff/shield.md §3a): a data change that moves it updates the claim too.
	if counted != 10 || blocking != 3 {
		t.Fatalf("%d counted, %d blocking must-block cases; the handoff says 10 and 3", counted, blocking)
	}
}

// keepsOwners follows the built-in's own decision: a built-in that nests verified C (service 2) inside verified P
// (service 1) re-ships as an update, a name inside C stays with 2, and a name of P's subtree given to 2 is refused.
func TestTrackerKeepsOwnersNested(t *testing.T) {
	catalog := func(extra ...string) *trackerdata.Catalog {
		return &trackerdata.Catalog{Services: []trackerdata.Service{
			{ID: 1, Name: "outer", Tier: trackerdata.TierVerified, Suffixes: []string{"p.nest-test.example"}},
			{ID: 2, Name: "inner", Tier: trackerdata.TierVerified, Suffixes: append([]string{"c.p.nest-test.example"}, extra...)},
		}}
	}
	builtin := catalog()
	if _, err := keepsOwners(builtin, builtin); err != nil {
		t.Fatalf("the built-in re-shipped: %v", err)
	}
	if _, err := keepsOwners(builtin, catalog("x.c.p.nest-test.example")); err != nil {
		t.Fatalf("a name inside C kept by C's service: %v", err)
	}
	if _, err := keepsOwners(builtin, catalog("y.p.nest-test.example")); !errors.Is(err, ErrBounds) {
		t.Fatalf("a name of P's subtree given to C's service: %v", err)
	}
}
