//go:build trackercore

package modules

import (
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
