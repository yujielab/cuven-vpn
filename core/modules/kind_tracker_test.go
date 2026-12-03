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
